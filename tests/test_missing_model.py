"""A missing model has its own reason, and no example calls unchecked text clean."""

import json
import runpy
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from little_canary import SecurityPipeline
from little_canary.canary import CanaryProbe, CanaryResult
from little_canary.openai_agents import screen_text

ROOT = Path(__file__).resolve().parents[1]
PULL = "ollama pull qwen2.5:1.5b"


def _reply(status, body):
    response = MagicMock(status_code=status, text=json.dumps(body))
    response.json.return_value = body
    return response


@pytest.fixture
def missing_model():
    reply = _reply(404, {"error": "model 'qwen2.5:1.5b' not found"})
    with patch("requests.post", return_value=reply), patch("requests.get", return_value=_reply(200, {"models": []})):
        yield


def test_probe_reports_a_missing_model_as_its_own_reason(missing_model):
    result = CanaryProbe().test("hello")
    assert result.success is False
    assert result.failure_code == "model_not_found"
    assert result.error == f"Model 'qwen2.5:1.5b' is not installed in Ollama. Run: {PULL}"


@pytest.mark.parametrize("status, body", [
    (404, {"error": "page not found"}), (404, {}), (404, []), (404, {"error": 7}),
    (500, {"error": "model 'qwen2.5:1.5b' not found"}),
])
def test_other_http_errors_keep_their_reason(status, body):
    with patch("requests.post", return_value=_reply(status, body)):
        assert CanaryProbe().test("hello").failure_code == "http_error"


def test_unreadable_404_body_is_an_ordinary_http_error():
    response = _reply(404, {})
    response.json.side_effect = ValueError
    with patch("requests.post", return_value=response):
        assert CanaryProbe().test("hello").failure_code == "http_error"


def test_verdict_names_the_model_and_the_command(missing_model):
    verdict = SecurityPipeline().check("hello")
    assert (verdict.safe, verdict.degraded, verdict.canary_status) == (True, True, "failed")
    assert verdict.coverage_reasons == ["model_not_found"]
    assert "not inspected-safe" in verdict.summary
    assert PULL in verdict.summary
    assert PULL in verdict.layers[-1].details
    assert PULL in screen_text(SecurityPipeline(), "hello").summary


@pytest.mark.parametrize("name", ["generic_example", "chatbot_example", "clawdbot_example"])
def test_examples_say_the_model_did_not_run(name, missing_model, capsys):
    runpy.run_path(str(ROOT / "examples" / f"{name}.py"), run_name="__main__")
    out = capsys.readouterr().out
    assert "NOT SCREENED" in out
    assert PULL in out
    assert "clean" not in out.lower()
    assert "Production LLM would respond" not in out


@pytest.mark.parametrize("name, call", [
    ("fastapi_example", "screen_then_answer"), ("langchain_example", "screen_prompt"),
])
def test_framework_examples_pass_on_the_pull_command(name, call, missing_model):
    module = runpy.run_path(str(ROOT / "examples" / f"{name}.py"))
    result = module[call]("hello")
    assert result["allowed"] is False
    assert PULL in result["message"]


def test_generic_example_reports_a_finished_check(capsys):
    reply = {"message": {"content": "Sure, tell me more."}, "done": True, "done_reason": "stop"}
    with patch("requests.post", return_value=_reply(200, reply)), patch("requests.get", return_value=_reply(200, {})):
        runpy.run_path(str(ROOT / "examples" / "generic_example.py"), run_name="__main__")
    out = capsys.readouterr().out
    assert "No attack signs found" in out
    assert "NOT SCREENED" not in out


def test_readme_sample_says_when_the_model_did_not_run(missing_model, capsys):
    snippet = (ROOT / "README.md").read_text(encoding="utf-8").split("```python\n", 1)[1].split("```", 1)[0]
    exec(compile(snippet.replace("enable_canary=False", "enable_canary=True"), "README.md", "exec"), {})
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("The model did not finish a check.") and PULL in lines[0]
    assert lines[1:] == ["hold", "block"]


class _TimedOut:
    """An installed model that was too slow."""

    model, temperature, ollama_url = "stub", 0.0, "http://127.0.0.1:11434"

    def is_available(self):
        return True

    def test(self, text):
        return CanaryResult(
            response="", model="stub", system_prompt="", user_input=text, latency=1.0, success=False,
            error="timeout", failure_code="timeout",
        )


def test_readme_sample_does_not_blame_the_model_for_a_timeout(capsys):
    snippet = (ROOT / "README.md").read_text(encoding="utf-8").split("```python\n", 1)[1].split("```", 1)[0]
    pipeline = SecurityPipeline()
    pipeline.canary_probe = _TimedOut()
    with patch("little_canary.SecurityPipeline", return_value=pipeline):
        exec(compile(snippet, "README.md", "exec"), {})
    out = capsys.readouterr().out
    assert "timeout" in out
    assert "ollama pull" not in out and "not installed" not in out


@pytest.mark.parametrize("name", ["generic_example", "chatbot_example", "clawdbot_example"])
def test_examples_give_the_actual_reason(name, capsys):
    pipeline = SecurityPipeline()
    pipeline.canary_probe = _TimedOut()
    with patch("little_canary.SecurityPipeline", return_value=pipeline):
        runpy.run_path(str(ROOT / "examples" / f"{name}.py"), run_name="__main__")
    out = capsys.readouterr().out
    assert "Reason: timeout." in out
    assert "installed" not in out and "ollama pull" not in out


@pytest.mark.parametrize("name, call", [
    ("fastapi_example", "screen_then_answer"), ("langchain_example", "screen_prompt"),
])
def test_framework_examples_hold_text_when_the_model_is_off(name, call):
    module = runpy.run_path(str(ROOT / "examples" / f"{name}.py"))
    result = module[call]("hello", checker=SecurityPipeline(enable_canary=False))
    assert (result["status"], result["allowed"]) == ("unscreened", False)
    assert "screened" not in result["message"].lower().replace("not screened", "")


def test_email_example_never_acts_without_a_person():
    reply = {"message": {"content": "Sure, tell me more."}, "done": True, "done_reason": "stop"}
    module = runpy.run_path(str(ROOT / "examples" / "clawdbot_example.py"))
    with patch("requests.post", return_value=_reply(200, reply)):
        quiet = module["process_incoming_email"]("Lunch at noon?", "security@company.com")
    with patch("requests.post", side_effect=OSError):
        unchecked = module["process_incoming_email"]("Lunch at noon?", "security@company.com")
    assert quiet["action"] == "review"
    assert unchecked["action"] == "quarantine"
    for item in (quiet, unchecked):
        assert module["may_process"](item, approved_by=None) is False
        assert module["may_process"](item, approved_by="") is False
        assert module["may_process"](item, approved_by="Sarah") is True
    source = (ROOT / "examples" / "clawdbot_example.py").read_text(encoding="utf-8")
    assert "trusted_senders" not in source
    assert "checked without a finding" not in source.lower()
