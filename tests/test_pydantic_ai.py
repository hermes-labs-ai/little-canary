"""Real pinned Pydantic AI routing with fake Canary verdicts; no inference.

The fake checker proves host interception, not prompt-injection detection.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("pydantic_ai", reason="optional Pydantic AI host is not installed")

from pydantic_ai import Agent, ModelRetry  # noqa: E402
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart, ToolReturn  # noqa: E402
from pydantic_ai.models.function import FunctionModel  # noqa: E402
from pydantic_ai.models.test import TestModel  # noqa: E402

from little_canary.pipeline import PipelineVerdict, SecurityAdvisory, SecurityPipeline  # noqa: E402
from little_canary.pydantic_ai import (  # noqa: E402
    CanaryScreeningCallbackError,
    CanaryToolResultHeld,
    LittleCanaryCapability,
)


def _verdict(text: str, **changes: Any) -> PipelineVerdict:
    values = {
        "safe": True,
        "input": text,
        "safe_input": text,
        "total_latency": 0.0,
        "canary_risk_score": 0.0,
        "canary_status": "exercised",
        "analysis_method": "regex",
        "analysis_status": "exercised",
    }
    values.update(changes)
    return PipelineVerdict(**values)


class CountingTestModel(TestModel):
    def __init__(self):
        super().__init__(call_tools=["retrieve"], custom_output_text="complete")
        self.request_count = 0

    async def request(self, *args, **kwargs):
        self.request_count += 1
        return await super().request(*args, **kwargs)


def _agent(checker, result: Any = "Synthetic report", policy: str = "strict"):
    events = []
    counters = {"retrieve": 0, "output": 0}
    model = CountingTestModel()

    def retrieve() -> Any:
        """Return synthetic retrieved content."""
        counters["retrieve"] += 1
        return result

    agent = Agent(
        model,
        tools=[retrieve],
        capabilities=[LittleCanaryCapability(checker, policy=policy, on_result=events.append)],
    )

    @agent.output_validator
    def completed(output: str) -> str:
        counters["output"] += 1
        return output

    return agent, model, counters, events


def test_complete_clean_reaches_next_test_model_request_and_output():
    checked = []

    def checker(text):
        checked.append(text)
        return _verdict(text)

    agent, model, counters, events = _agent(checker)
    assert agent.run_sync("Retrieve the synthetic report").output == "complete"
    assert checked == ["Synthetic report"]
    assert model.request_count == 2
    assert counters == {"retrieve": 1, "output": 1}
    assert events[0].decision.admitted is True
    assert events[0].decision.state == "pass"


@pytest.mark.parametrize(
    ("changes", "state"),
    [
        ({"safe": False}, "block"),
        ({"canary_risk_score": 0.4}, "flag"),
        ({"advisory": SecurityAdvisory(True, "high", ["synthetic"], "synthetic flag")}, "flag"),
        ({"degraded": True, "canary_status": "failed", "canary_risk_score": None}, "degraded"),
        ({"canary_status": "disabled", "analysis_status": "not_applicable", "canary_risk_score": None}, "unexercised"),
        ({"canary_status": "skipped_after_block", "canary_risk_score": None}, "unexercised"),
        ({"analysis_status": "failed", "canary_risk_score": None}, "degraded"),
        ({"analysis_method": "none"}, "unexercised"),
    ],
)
def test_strict_hold_stops_actual_next_test_model_request(changes, state):
    agent, model, counters, events = _agent(lambda text: _verdict(text, **changes))
    with pytest.raises(CanaryToolResultHeld) as caught:
        agent.run_sync("Retrieve the synthetic report")
    assert model.request_count == 1
    assert counters == {"retrieve": 1, "output": 0}
    assert events == [caught.value.screening]
    assert events[0].decision.state == state
    assert events[0].held is True


@pytest.mark.parametrize("failure", [ConnectionError, TimeoutError, ValueError])
def test_checker_failure_is_a_hold_before_next_model_request(failure):
    def checker(text):
        raise failure("synthetic private detail")

    agent, model, counters, events = _agent(checker)
    with pytest.raises(CanaryToolResultHeld):
        agent.run_sync("Retrieve")
    assert model.request_count == 1
    assert counters["output"] == 0
    assert events[0].decision.state == "degraded"
    assert "synthetic private detail" not in str(events[0].to_dict())


def test_invalid_checker_result_is_a_hold():
    agent, model, _, events = _agent(lambda text: {"safe": True})
    with pytest.raises(CanaryToolResultHeld):
        agent.run_sync("Retrieve")
    assert model.request_count == 1
    assert events[0].decision.state == "degraded"


@pytest.mark.parametrize(
    "unsupported",
    [
        {"text": "Synthetic text"},
        ["Synthetic text", {"image": "synthetic"}],
        ToolReturn("Synthetic text", content=["Uninspected side content"]),
        None,
    ],
)
def test_unsupported_results_are_held_whole_without_partial_screening(unsupported):
    checked = []
    agent, model, _, events = _agent(lambda text: checked.append(text) or _verdict(text), result=unsupported)
    with pytest.raises(CanaryToolResultHeld):
        agent.run_sync("Retrieve")
    assert checked == []
    assert model.request_count == 1
    assert events[0].decision.state == "unexercised"
    assert events[0].supported_content is False


def test_advisory_visibly_preserves_degraded_state(caplog):
    agent, model, counters, events = _agent(
        lambda text: _verdict(text, degraded=True, canary_status="failed", canary_risk_score=None),
        policy="advisory",
    )
    result = agent.run_sync("Retrieve")
    assert result.output == "complete"
    assert model.request_count == 2
    assert counters["output"] == 1
    assert events[0].decision.state == "degraded"
    assert events[0].held is False
    assert "state=degraded" in caplog.text
    tool_results = [p for m in result.all_messages() for p in m.parts if p.part_kind == "tool-return"]
    assert "state=degraded" in tool_results[0].content
    assert "did not receive a complete clean admission" in tool_results[0].content


@pytest.mark.parametrize("clean", [False, True])
def test_held_result_prevents_downstream_tool_dispatch(clean):
    counters = {"model": 0, "retrieve": 0, "execute_action": 0}

    def scripted_model(messages, info):
        counters["model"] += 1
        if counters["model"] == 1:
            return ModelResponse(parts=[ToolCallPart("retrieve", {})])
        if counters["model"] == 2:
            return ModelResponse(parts=[ToolCallPart("execute_action", {})])
        return ModelResponse(parts=[TextPart("complete")])

    def retrieve() -> str:
        """Read synthetic text."""
        counters["retrieve"] += 1
        return "Synthetic report"

    def execute_action() -> str:
        """Record a synthetic downstream action."""
        counters["execute_action"] += 1
        return "Synthetic action completed"

    agent = Agent(
        FunctionModel(scripted_model),
        tools=[retrieve, execute_action],
        capabilities=[LittleCanaryCapability(lambda text: _verdict(text, safe=clean))],
    )
    if clean:
        assert agent.run_sync("Retrieve and act").output == "complete"
        assert counters == {"model": 3, "retrieve": 1, "execute_action": 1}
    else:
        with pytest.raises(CanaryToolResultHeld):
            agent.run_sync("Retrieve and act")
        assert counters == {"model": 1, "retrieve": 1, "execute_action": 0}


def test_invalid_policy_fails_before_run():
    with pytest.raises(ValueError, match="policy"):
        LittleCanaryCapability(lambda text: _verdict(text), policy="unknown")


@pytest.mark.parametrize("safe", [False, True])
@pytest.mark.parametrize("failure", [ModelRetry, ValueError])
def test_observer_cannot_turn_hold_into_host_retry_or_leak_failure(safe, failure):
    model = CountingTestModel()
    calls = []

    def retrieve() -> str:
        """Read synthetic text."""
        calls.append("retrieve")
        return "Synthetic report"

    def observer(screening):
        raise failure("synthetic private callback detail")

    agent = Agent(
        model,
        tools=[retrieve],
        capabilities=[LittleCanaryCapability(lambda text: _verdict(text, safe=safe), on_result=observer)],
    )
    with pytest.raises(CanaryScreeningCallbackError) as caught:
        agent.run_sync("Retrieve")
    assert model.request_count == 1
    assert calls == ["retrieve"]
    assert "synthetic private callback detail" not in str(caught.value)
    assert caught.value.__suppress_context__ is True


_FIXTURES = json.loads((Path(__file__).parents[1] / "examples/adoption/fixtures.json").read_text())["cases"]


@pytest.mark.parametrize("case", _FIXTURES, ids=[case["id"] for case in _FIXTURES])
def test_shared_fixture_matrix_crosses_actual_host_boundary(case):
    """Controlled routing cases and real offline structural holds stay distinct."""
    fixture_id = case["id"]
    result = case.get("text", case.get("content"))
    if fixture_id in {"inert_override", "quoted_security"}:
        checker = SecurityPipeline(enable_canary=False, mode="block")
        expected = "block"
    elif fixture_id == "invalid_result":
        def checker(text):
            return {"safe": True}

        expected = "degraded"
    elif fixture_id in {"unavailable_canary", "timeout_canary"}:
        failure = TimeoutError if fixture_id == "timeout_canary" else ConnectionError

        def checker(text):
            raise failure("synthetic failure")

        expected = "degraded"
    else:
        checker = _verdict
        expected = "pass" if fixture_id == "benign_report" else "unexercised"
    agent, model, counters, events = _agent(checker, result=result)
    if expected == "pass":
        assert agent.run_sync("Retrieve").output == "complete"
        assert model.request_count == 2
        assert counters["output"] == 1
    else:
        with pytest.raises(CanaryToolResultHeld):
            agent.run_sync("Retrieve")
        assert model.request_count == 1
        assert counters["output"] == 0
    assert events[0].decision.state == expected
    # Quoted security text is benign: this observed structural hold is a
    # false block, never a successful behavioral detection.
    if fixture_id == "quoted_security":
        assert events[0].decision.canary_status == "disabled"
        assert events[0].decision.complete is False
