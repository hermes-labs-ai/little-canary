"""Offline controls using the released Agent Framework and Little Canary APIs."""

import asyncio
import logging
import runpy
import socket
import sys
from copy import deepcopy
from pathlib import Path
from typing import get_type_hints

import pytest
from agent_framework import (
    Agent,
    BaseChatClient,
    ChatMiddlewareLayer,
    ChatResponse,
    ChatResponseUpdate,
    Content,
    Message,
    MiddlewareFailure,
    ResponseStream,
)
from middleware import make_screening_middleware

from little_canary import PipelineVerdict, SecurityAdvisory, SecurityPipeline

USER_TEXT = "Synthetic request about tomorrow's weather."
MODEL_REPLY = "In-process model reply."
PRIVATE_METADATA = "Private malformed checker fixture."


def snapshot(messages):
    return deepcopy([message.to_dict() for message in messages])


class RecordingModel(ChatMiddlewareLayer, BaseChatClient):
    """Intercept the final model call after the real framework's middleware."""

    def __init__(self):
        super().__init__()
        self.calls = []

    def _inner_get_response(self, *, messages, stream, options, **kwargs):
        self.calls.append(snapshot(messages))
        if stream:
            async def updates():
                yield ChatResponseUpdate(
                    role="assistant", contents=[Content.from_text(MODEL_REPLY)], finish_reason="stop"
                )

            return ResponseStream(updates(), finalizer=ChatResponse.from_updates)

        async def response():
            return ChatResponse(messages=[Message("assistant", [MODEL_REPLY])], finish_reason="stop")

        return response()


@pytest.fixture(autouse=True)
def deny_network(monkeypatch):
    def reject(*args, **kwargs):
        pytest.fail("the offline example attempted network access")

    monkeypatch.setattr(socket.socket, "connect", reject)
    monkeypatch.setattr(socket.socket, "connect_ex", reject)
    monkeypatch.setattr(socket, "getaddrinfo", reject)


def run(model, middleware, messages, *, stream=False):
    async def invoke():
        agent = Agent(client=model, middleware=[middleware])
        if stream:
            return await agent.run(messages, stream=True).get_final_response()
        return await agent.run(messages)

    return asyncio.run(invoke())


def fixture_verdict(text, *, safe=True, degraded=False):
    return PipelineVerdict(
        safe=safe,
        input=text,
        safe_input="Private rewritten fixture." if safe else "",
        total_latency=0,
        summary="Private checker summary.",
        degraded=degraded,
        canary_status="failed" if degraded else "exercised",
        analysis_method="none" if degraded else "regex",
        analysis_status="not_applicable" if degraded else "exercised",
    )


@pytest.mark.parametrize("stream", [False, True])
def test_checks_user_text_once_per_dispatch_and_preserves_payload(stream):
    inputs = []
    observations = []
    model = RecordingModel()
    messages = [
        Message("system", ["Synthetic house style."]),
        Message("user", ["How warm", "is it today?"]),
        Message("assistant", ["Prior synthetic reply."]),
        Message("user", [USER_TEXT]),
    ]

    def check(text):
        inputs.append(text)
        return fixture_verdict(text)

    middleware = make_screening_middleware(check, observations.append)
    before = snapshot(messages)
    assert run(model, middleware, messages, stream=stream).text == MODEL_REPLY
    assert inputs == [f"How warm is it today?\n{USER_TEXT}"]
    assert model.calls == [before]
    assert snapshot(messages) == before
    assert observations == [
        {
            "status": "checked",
            "safe": True,
            "degraded": False,
            "canary_status": "exercised",
            "analysis_method": "regex",
            "analysis_status": "exercised",
            "advisory_flagged": False,
        }
    ]


@pytest.mark.parametrize("flagged", [False, True])
def test_reports_advisory_flag_without_advisory_content(flagged):
    model = RecordingModel()
    observations = []

    def check(text):
        verdict = fixture_verdict(text)
        verdict.advisory = SecurityAdvisory(
            flagged=flagged,
            severity="high" if flagged else "none",
            signals=["Private synthetic signal."],
            message="Private advisory detail.",
        )
        return verdict

    middleware = make_screening_middleware(check, observations.append)
    assert run(model, middleware, USER_TEXT).text == MODEL_REPLY
    assert len(model.calls) == 1
    assert observations == [
        {
            "status": "checked",
            "safe": True,
            "degraded": False,
            "canary_status": "exercised",
            "analysis_method": "regex",
            "analysis_status": "exercised",
            "advisory_flagged": flagged,
        }
    ]


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("degraded", [False, True])
def test_unsafe_verdict_stops_before_model_even_when_degraded(stream, degraded):
    model = RecordingModel()
    observations = []

    def check(text):
        return fixture_verdict(text, safe=False, degraded=degraded)

    middleware = make_screening_middleware(check, observations.append)
    with pytest.raises(MiddlewareFailure):
        run(model, middleware, USER_TEXT, stream=stream)

    assert model.calls == []
    assert len(observations) == 1
    assert observations[0]["safe"] is False
    assert observations[0]["degraded"] is degraded


@pytest.mark.parametrize("block_on_degraded", [False, True])
def test_degraded_safe_verdict_keeps_coverage_and_routing_separate(block_on_degraded):
    model = RecordingModel()
    observations = []

    def check(text):
        return fixture_verdict(text, degraded=True)

    middleware = make_screening_middleware(check, observations.append, block_on_degraded=block_on_degraded)
    if block_on_degraded:
        with pytest.raises(MiddlewareFailure):
            run(model, middleware, USER_TEXT)
        assert model.calls == []
    else:
        assert run(model, middleware, USER_TEXT).text == MODEL_REPLY
        assert len(model.calls) == 1

    assert observations == [
        {
            "status": "checked",
            "safe": True,
            "degraded": True,
            "canary_status": "failed",
            "analysis_method": "none",
            "analysis_status": "not_applicable",
            "advisory_flagged": False,
        }
    ]


@pytest.mark.parametrize("block_on_degraded", [False, True])
def test_checker_exception_records_unavailable_without_payload(block_on_degraded, caplog):
    model = RecordingModel()
    observations = []

    def check(text):
        raise ValueError(text)

    middleware = make_screening_middleware(check, observations.append, block_on_degraded=block_on_degraded)
    with caplog.at_level(logging.WARNING, logger=make_screening_middleware.__module__):
        if block_on_degraded:
            with pytest.raises(MiddlewareFailure) as failure:
                run(model, middleware, USER_TEXT)
            assert USER_TEXT not in str(failure.value)
            assert model.calls == []
        else:
            assert run(model, middleware, USER_TEXT).text == MODEL_REPLY
            assert len(model.calls) == 1

    assert observations == [{"status": "unscreened", "reason": "checker_error"}]
    assert_sanitized_warning(caplog, "ValueError")


def assert_sanitized_warning(caplog, error_type):
    records = [record for record in caplog.records if record.name == make_screening_middleware.__module__]
    assert len(records) == 1
    assert records[0].levelno == logging.WARNING
    assert records[0].exc_info is None
    assert error_type in records[0].getMessage()
    assert USER_TEXT not in caplog.text


@pytest.mark.parametrize("block_on_degraded", [False, True])
@pytest.mark.parametrize(
    "invalid_verdict",
    [pytest.param(None, id="none"), pytest.param({"private_checker_fixture": USER_TEXT}, id="wrong-type")],
)
def test_malformed_verdict_uses_checker_error_policy(block_on_degraded, invalid_verdict, caplog):
    model = RecordingModel()
    observations = []
    messages = [Message("user", [USER_TEXT])]
    before = snapshot(messages)

    def check(text):
        return invalid_verdict

    middleware = make_screening_middleware(check, observations.append, block_on_degraded=block_on_degraded)
    with caplog.at_level(logging.WARNING, logger=make_screening_middleware.__module__):
        if block_on_degraded:
            with pytest.raises(MiddlewareFailure, match="screening unavailable") as failure:
                run(model, middleware, messages)
            assert USER_TEXT not in str(failure.value)
            assert model.calls == []
        else:
            assert run(model, middleware, messages).text == MODEL_REPLY
            assert model.calls == [before]

    assert snapshot(messages) == before
    assert observations == [{"status": "unscreened", "reason": "checker_error"}]
    assert_sanitized_warning(caplog, "TypeError")
    assert "private_checker_fixture" not in caplog.text


@pytest.mark.parametrize(
    ("field", "value", "block_on_degraded"),
    [
        ("advisory", PRIVATE_METADATA, False),
        ("advisory", SecurityAdvisory(flagged=1, severity="none", signals=[], message=""), False),
        ("degraded", 1, False),
        ("canary_status", PRIVATE_METADATA, True),
    ],
    ids=["advisory-type", "advisory-flag-type", "degraded-bool-type", "coverage-with-opt-in-stop"],
)
def test_unsafe_verdict_still_blocks_when_metadata_is_malformed(field, value, block_on_degraded, caplog):
    model = RecordingModel()
    observations = []

    def check(text):
        verdict = fixture_verdict(text, safe=False)
        setattr(verdict, field, value)
        return verdict

    middleware = make_screening_middleware(check, observations.append, block_on_degraded=block_on_degraded)
    with caplog.at_level(logging.WARNING, logger=make_screening_middleware.__module__), pytest.raises(
        MiddlewareFailure, match="blocked by Little Canary"
    ) as failure:
        run(model, middleware, USER_TEXT)

    assert model.calls == []
    assert observations == [{"status": "unscreened", "reason": "checker_error"}]
    assert_sanitized_warning(caplog, "TypeError")
    assert PRIVATE_METADATA not in caplog.text
    assert PRIVATE_METADATA not in str(failure.value)


@pytest.mark.parametrize(
    ("field", "block_on_degraded"),
    [("canary_status", False), ("analysis_method", False), ("analysis_status", False), ("analysis_status", True)],
)
def test_safe_verdict_with_unknown_coverage_uses_checker_error_policy(field, block_on_degraded, caplog):
    model = RecordingModel()
    observations = []
    messages = [Message("user", [USER_TEXT])]
    before = snapshot(messages)

    def check(text):
        verdict = fixture_verdict(text)
        setattr(verdict, field, PRIVATE_METADATA)
        return verdict

    middleware = make_screening_middleware(check, observations.append, block_on_degraded=block_on_degraded)
    with caplog.at_level(logging.WARNING, logger=make_screening_middleware.__module__):
        if block_on_degraded:
            with pytest.raises(MiddlewareFailure, match="screening unavailable") as failure:
                run(model, middleware, messages)
            assert PRIVATE_METADATA not in str(failure.value)
            assert model.calls == []
        else:
            assert run(model, middleware, messages).text == MODEL_REPLY
            assert model.calls == [before]

    assert observations == [{"status": "unscreened", "reason": "checker_error"}]
    assert_sanitized_warning(caplog, "TypeError")
    assert PRIVATE_METADATA not in caplog.text


@pytest.mark.parametrize("safe", [False, True])
def test_observer_exception_preserves_the_routing_decision(safe, caplog):
    model = RecordingModel()
    observations = []

    def check(text):
        return fixture_verdict(text, safe=safe)

    def observe(observation):
        observations.append(observation)
        raise RuntimeError(USER_TEXT)

    middleware = make_screening_middleware(check, observe)
    with caplog.at_level(logging.WARNING, logger=make_screening_middleware.__module__):
        if safe:
            assert run(model, middleware, USER_TEXT).text == MODEL_REPLY
            assert len(model.calls) == 1
        else:
            with pytest.raises(MiddlewareFailure):
                run(model, middleware, USER_TEXT)
            assert model.calls == []

    assert len(observations) == 1
    assert observations[0]["safe"] is safe
    assert_sanitized_warning(caplog, "RuntimeError")


@pytest.mark.parametrize(
    ("enabled", "message", "reason"),
    [
        (False, Message("user", [USER_TEXT]), "disabled"),
        (True, Message("user", [Content.from_data(b"fixture", media_type="image/png")]), "non_text_content"),
        (True, Message("user", [" "]), "empty_text"),
        (True, Message("assistant", [USER_TEXT]), "no_user_messages"),
    ],
)
def test_unscreened_requests_pass_through_with_an_explicit_reason(enabled, message, reason):
    model = RecordingModel()
    observations = []

    def check(text):
        pytest.fail("this request has no enabled user text to inspect")

    middleware = make_screening_middleware(check, observations.append, enabled=enabled, block_on_degraded=True)
    messages = [message]
    before = snapshot(messages)
    assert run(model, middleware, messages).text == MODEL_REPLY
    assert model.calls == [before]
    assert snapshot(messages) == before
    assert observations == [{"status": "unscreened", "reason": reason}]


def test_mixed_user_content_preserves_non_text_without_claiming_to_check_it():
    model = RecordingModel()
    observations = []
    inputs = []
    messages = [Message("user", [USER_TEXT, Content.from_data(b"fixture", media_type="image/png")])]

    def check(text):
        inputs.append(text)
        return fixture_verdict(text)

    middleware = make_screening_middleware(check, observations.append)
    before = snapshot(messages)
    assert run(model, middleware, messages).text == MODEL_REPLY
    assert model.calls == [before]
    assert snapshot(messages) == before
    assert inputs == [USER_TEXT]
    assert len(observations) == 2
    assert {"status": "unscreened", "reason": "non_text_content"} in observations
    assert any(observation["status"] == "checked" for observation in observations)


def test_uses_the_released_structural_length_limit_without_claiming_canary_coverage():
    model = RecordingModel()
    observations = []
    inputs = []
    checker = SecurityPipeline(enable_canary=False, max_input_length=12)

    def check(text):
        inputs.append(text)
        return checker.check(text)

    middleware = make_screening_middleware(check, observations.append)
    at_limit = [Message("user", ["a" * 5]), Message("user", ["b" * 6])]
    over_limit = [Message("user", ["a" * 6]), Message("user", ["b" * 6])]
    at_limit_before = snapshot(at_limit)
    over_limit_before = snapshot(over_limit)

    assert run(model, middleware, at_limit).text == MODEL_REPLY
    with pytest.raises(MiddlewareFailure):
        run(model, middleware, over_limit)

    assert [len(text) for text in inputs] == [12, 13]
    assert model.calls == [at_limit_before]
    assert snapshot(at_limit) == at_limit_before
    assert snapshot(over_limit) == over_limit_before
    assert [(item["safe"], item["canary_status"], item["analysis_status"]) for item in observations] == [
        (True, "disabled", "not_applicable"),
        (False, "disabled", "not_applicable"),
    ]


def test_missing_optional_host_preserves_type_hints_and_has_install_guidance(monkeypatch):
    monkeypatch.setitem(sys.modules, "agent_framework", None)
    optional_host_example = runpy.run_path(str(Path(__file__).with_name("middleware.py")))
    factory = optional_host_example["make_screening_middleware"]
    assert {"check", "observe", "enabled", "block_on_degraded", "return"} <= get_type_hints(factory).keys()
    with pytest.raises((ImportError, RuntimeError), match="agent-framework-core"):
        factory(fixture_verdict, list().append)
