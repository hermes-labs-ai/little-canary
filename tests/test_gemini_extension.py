from __future__ import annotations

import json
import shlex
import shutil
import subprocess
import sys
from io import BytesIO
from pathlib import Path
from urllib.error import URLError
from urllib.request import ProxyHandler

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from little_canary_before_agent import DIRECT_OPENER, evaluate  # noqa: E402


class _Response:
    def __init__(self, body: dict[str, object]):
        self._body = BytesIO(json.dumps(body).encode())

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self, size: int) -> bytes:
        return self._body.read(size)


class _RawResponse(_Response):
    def __init__(self, body: bytes):
        self._body = BytesIO(body)


def _input(prompt: str = "summarize this") -> dict[str, object]:
    return {"hook_event_name": "BeforeAgent", "prompt": prompt}


def test_default_loopback_client_disables_environment_proxies() -> None:
    proxy_handlers = [handler for handler in DIRECT_OPENER.handlers if isinstance(handler, ProxyHandler)]
    assert proxy_handlers == []


def _opener(verdict: dict[str, object]):
    def open_request(request, timeout):
        assert request.full_url == "http://127.0.0.1:18421/check"
        assert timeout == 3
        assert json.loads(request.data) == {"text": _input()["prompt"]}
        return _Response(verdict)

    return open_request


def test_exercised_safe_verdict_allows_agent() -> None:
    result = evaluate(
        _input(),
        {},
        opener=_opener({"safe": True, "degraded": False, "canary_status": "exercised", "analysis_status": "exercised"}),
    )
    assert result == {
        "decision": "allow",
        "reason": "Little Canary allowed this prompt after exercised screening.",
    }


def test_unsafe_verdict_denies_agent() -> None:
    result = evaluate(
        _input(),
        {},
        opener=_opener({"safe": False, "degraded": False, "canary_status": "exercised"}),
    )
    assert result["decision"] == "deny"
    assert "before the Gemini agent started" in result["reason"]


@pytest.mark.parametrize("failure_mode, expected", [("allow", "allow"), ("deny", "deny")])
def test_degraded_coverage_obeys_explicit_failure_policy(failure_mode: str, expected: str) -> None:
    result = evaluate(
        _input(),
        {"LITTLE_CANARY_FAILURE_MODE": failure_mode},
        opener=_opener({"safe": True, "degraded": True, "canary_status": "failed"}),
    )
    assert result["decision"] == expected
    assert "coverage was not exercised" in result["reason"]


@pytest.mark.parametrize("failure_mode", ["allow", "deny"])
def test_degraded_coverage_preserves_existing_advisory(failure_mode: str) -> None:
    verdict = {
        "safe": True,
        "degraded": True,
        "canary_status": "failed",
        "advisory": {"flagged": True, "message": "private detail"},
    }
    result = evaluate(_input(), {"LITTLE_CANARY_FAILURE_MODE": failure_mode}, opener=_opener(verdict))
    assert result["decision"] == failure_mode
    notices = [result["reason"]]
    if failure_mode == "allow":
        notices.append(result["systemMessage"])
    for notice in notices:
        assert "flagged this prompt" in notice
        assert "coverage was not exercised in full" in notice
    assert "private detail" not in json.dumps(result)


@pytest.mark.parametrize("analysis", [{}, {"analysis_status": "failed"}, {"analysis_status": "not_applicable"}])
def test_incomplete_analysis_obeys_failure_policy(analysis: dict[str, object]) -> None:
    verdict = {"safe": True, "degraded": False, "canary_status": "exercised", **analysis}
    allowed = evaluate(_input(), {}, opener=_opener(verdict))
    assert allowed.get("decision", "allow") == "allow"
    assert "Check the local screening service" in allowed["systemMessage"]
    rejected = evaluate(_input(), {"LITTLE_CANARY_FAILURE_MODE": "deny"}, opener=_opener(verdict))
    assert rejected["decision"] == "deny"
    assert "fail-closed" in rejected["reason"]


def test_explicit_unsafe_verdict_takes_priority_over_missing_coverage() -> None:
    result = evaluate(_input(), {}, opener=_opener({"safe": False}))
    assert result["decision"] == "deny"
    assert "rejected this prompt" in result["reason"]


def test_transport_failure_is_bounded_and_fail_open_by_default() -> None:
    def unavailable(_request, timeout):
        assert timeout == 3
        raise URLError("offline")

    result = evaluate(_input(), {}, opener=unavailable)
    assert result["decision"] == "allow"
    assert "fail-open" in result["reason"]
    assert "continued" in result["systemMessage"]


def test_transport_failure_can_be_configured_fail_closed() -> None:
    def unavailable(_request, timeout):
        assert timeout == 3
        raise URLError("offline")

    result = evaluate(
        _input(),
        {"LITTLE_CANARY_FAILURE_MODE": "deny"},
        opener=unavailable,
    )
    assert result["decision"] == "deny"
    assert "configured fail-closed policy" in result["reason"]


def test_non_loopback_endpoint_is_rejected_without_network_call() -> None:
    result = evaluate(_input(), {"LITTLE_CANARY_ENDPOINT": "https://example.com/check"})
    assert result["decision"] == "allow"
    assert "invalid adapter configuration" in result["reason"]


def test_invalid_endpoint_obeys_fail_closed_policy() -> None:
    result = evaluate(
        _input(),
        {
            "LITTLE_CANARY_ENDPOINT": "https://example.com/check",
            "LITTLE_CANARY_FAILURE_MODE": "deny",
        },
    )
    assert result["decision"] == "deny"


@pytest.mark.parametrize("body", [b"not-json", b"x" * (64 * 1024 + 1)])
def test_malformed_or_oversized_response_is_not_treated_as_pass(body: bytes) -> None:
    result = evaluate(_input(), {}, opener=lambda *_args, **_kwargs: _RawResponse(body))
    assert result["decision"] == "allow"
    assert "screening unavailable" in result["reason"]
    assert "exercised screening" not in result["reason"]


def test_command_protocol_emits_single_gemini_hook_json_object() -> None:
    hook = ROOT / "scripts" / "little_canary_before_agent.py"
    proc = subprocess.run(
        [sys.executable, str(hook)],
        input=json.dumps(_input()),
        text=True,
        capture_output=True,
        env={
            "PATH": "/usr/bin:/bin",
            "LITTLE_CANARY_ENDPOINT": "https://example.com/check",
            "LITTLE_CANARY_TIMEOUT_MS": "100",
        },
        check=True,
    )
    output = json.loads(proc.stdout)
    assert output["decision"] == "allow"
    assert output["reason"].endswith("configured fail-open policy.")
    assert proc.stderr == ""


@pytest.mark.skipif(sys.platform == "win32", reason="Uses the POSIX shell used by Gemini on macOS and Linux")
def test_manifest_command_handles_spaces_in_extension_path(tmp_path: Path) -> None:
    extension = tmp_path / "Little Canary extension"
    scripts = extension / "scripts"
    scripts.mkdir(parents=True)
    shutil.copyfile(ROOT / "scripts" / "little_canary_before_agent.py", scripts / "little_canary_before_agent.py")
    manifest = json.loads((ROOT / "hooks" / "hooks.json").read_text())
    command = manifest["hooks"]["BeforeAgent"][0]["hooks"][0]["command"]
    interpreter, script_argument = command.split(maxsplit=1)
    assert interpreter == "python3"
    command = f"{shlex.quote(sys.executable)} {script_argument.replace('${extensionPath}', str(extension))}"

    proc = subprocess.run(
        ["/bin/sh", "-c", command],
        input=json.dumps(_input()),
        text=True,
        capture_output=True,
        env={"LITTLE_CANARY_ENDPOINT": "https://example.com/check"},
        check=True,
    )
    assert json.loads(proc.stdout)["decision"] == "allow"
    assert "invalid adapter configuration" in proc.stdout
    assert proc.stderr == ""


def test_short_http_response_cannot_report_complete_coverage():
    response = _Response({
        "safe": True, "degraded": False, "canary_status": "exercised", "analysis_status": "exercised",
    })
    response.length = 1
    result = evaluate(_input(), {}, opener=lambda *_args, **_kwargs: response)
    assert "unavailable" in str(result).lower()


def test_incomplete_http_read_uses_the_configured_failure_policy():
    from http.client import IncompleteRead

    class InterruptedResponse(_Response):
        def read(self, size: int) -> bytes:
            raise IncompleteRead(b"")

    result = evaluate(
        _input(),
        {"LITTLE_CANARY_FAILURE_MODE": "deny"},
        opener=lambda *_args, **_kwargs: InterruptedResponse({}),
    )
    assert result["decision"] == "deny"
    assert "unavailable" in str(result).lower()


LENGTH = "Input exceeds maximum length (4001 > 4000)"


def _long(safe: bool, details: str = LENGTH, **changes) -> dict:
    return {
        "safe": safe, "degraded": False, "blocked_by": None if safe else "structural_filter",
        "canary_status": "exercised" if safe else "skipped_after_block",
        "analysis_status": "exercised" if safe else "not_applicable",
        "layers": [{"name": "structural_filter", "status": "blocked", "coverage_reason": "too_long", "details": details}],
        **changes,
    }


@pytest.mark.parametrize("failure_mode", ["allow", "deny"])
def test_long_prompt_is_stopped_and_says_it_was_not_checked_in_full(failure_mode: str) -> None:
    result = evaluate(_input(), {"LITTLE_CANARY_FAILURE_MODE": failure_mode}, opener=_opener(_long(False)))
    assert result["decision"] == "deny"
    assert "too long" in result["reason"] and "Not checked in full" in result["reason"]
    assert "other findings" not in result["reason"]


def test_long_prompt_with_a_finding_reports_both() -> None:
    verdict = _long(False, LENGTH + "; Direct injection (instruction override)")
    reason = evaluate(_input(), {}, opener=_opener(verdict))["reason"]
    assert "Not checked in full" in reason and "other findings" in reason


@pytest.mark.parametrize("signal", ["format_anomaly", "canary_compromise"])
def test_long_prompt_that_the_canary_flags_reports_both(signal: str) -> None:
    verdict = _long(True, advisory={"flagged": True, "signals": [LENGTH, signal]})
    message = evaluate(_input(), {}, opener=_opener(verdict))["systemMessage"]
    assert "Little Canary flagged this prompt" in message
    assert "Not checked in full" in message and "other findings" in message


def test_long_prompt_keeps_its_flag_when_the_model_also_fails() -> None:
    verdict = _long(
        True, degraded=True, canary_status="failed", analysis_status="not_applicable",
        advisory={"flagged": True, "signals": [LENGTH]},
    )
    verdict["layers"].append({"name": "canary_probe", "status": "failed", "coverage_reason": "model_not_found", "details": "x"})
    message = evaluate(_input(), {}, opener=_opener(verdict))["systemMessage"]
    for words in ("not installed", "Not checked in full", "Little Canary flagged this prompt"):
        assert words in message


@pytest.mark.parametrize("failure_mode, held", [("allow", False), ("deny", True)])
def test_empty_prompt_is_reported_as_not_checked(failure_mode: str, held: bool) -> None:
    def no_request(*_args, **_kwargs):
        raise AssertionError("no request expected")

    result = evaluate({**_input(), "prompt": ""}, {"LITTLE_CANARY_FAILURE_MODE": failure_mode}, opener=no_request)
    assert (result.get("decision") == "deny") is held
    assert "the prompt is empty" in str(result)
