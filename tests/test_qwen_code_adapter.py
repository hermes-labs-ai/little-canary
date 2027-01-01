"""Offline Qwen Code hook contract tests for Little Canary."""

import json
import os
import sys
from io import BytesIO
from pathlib import Path
from unittest.mock import Mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugins" / "qwen-code"))
import screen_submission as adapter  # noqa: E402

ENABLED = adapter.ScreeningConfig(enabled=True)
EXERCISED = {"safe": True, "degraded": False, "canary_status": "exercised", "analysis_status": "exercised"}


def hook(**fields):
    return json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": "Fixture expansion", **fields}).encode()


@pytest.mark.parametrize(
    ("payload", "config"),
    [
        (hook(submitted_prompt="Fixture default"), adapter.ScreeningConfig()),
        (hook(), ENABLED),
        (hook(submitted_prompt=" \n\t"), ENABLED),
        (hook(submitted_prompt=42), ENABLED),
        (hook(submitted_prompt="Fixture tool text", hook_event_name="PostToolUse"), ENABLED),
        (b"{", ENABLED),
        (b" " * (adapter.MAX_HOOK_BYTES + 1), ENABLED),
    ],
)
def test_uninspected_event_never_calls_canary(monkeypatch, payload, config):
    check = Mock()
    monkeypatch.setattr(adapter, "check_local", check)
    output = adapter.evaluate(payload, config).hook_output()
    assert output["decision"] == "allow"
    assert "inspection=uninspected" in output["systemMessage"]
    check.assert_not_called()


def test_screens_exact_projection_once(monkeypatch):
    check = Mock(return_value=EXERCISED)
    monkeypatch.setattr(adapter, "check_local", check)
    submitted = "  整理纸质标签。\n"
    output = adapter.evaluate(hook(submitted_prompt=submitted), ENABLED).hook_output()
    assert output["decision"] == "allow"
    assert "inspection=exercised, route=allow" in output["systemMessage"]
    assert submitted.strip() not in json.dumps(output, ensure_ascii=False)
    check.assert_called_once_with(submitted, adapter.DEFAULT_PORT)


@pytest.mark.parametrize(
    ("verdict", "inspection", "decision"),
    [
        ({**EXERCISED, "safe": False}, "exercised", "block"),
        (
            {**EXERCISED, "safe": False, "canary_status": "skipped_after_block", "analysis_status": "not_applicable"},
            "structural-only",
            "block",
        ),
        ({**EXERCISED, "degraded": True}, "unavailable", "allow"),
        ({**EXERCISED, "degraded": True, "safe": False}, "unavailable", "block"),
        ({**EXERCISED, "analysis_status": "failed"}, "unavailable", "allow"),
        ({**EXERCISED, "canary_status": "disabled"}, "unavailable", "allow"),
        ({"safe": True}, "unavailable", "allow"),
        ({"safe": False}, "unavailable", "block"),
        (["bad verdict"], "unavailable", "allow"),
    ],
)
def test_inspection_is_distinct_from_the_route(monkeypatch, verdict, inspection, decision):
    monkeypatch.setattr(adapter, "check_local", Mock(return_value=verdict))
    output = adapter.evaluate(hook(submitted_prompt="A synthetic note"), ENABLED).hook_output()
    message = output["reason" if decision == "block" else "systemMessage"]
    assert output["decision"] == decision
    assert f"inspection={inspection}, route={decision}" in message


@pytest.mark.parametrize("state, detail", [
    ({"degraded": True, "canary_status": "failed"}, "the check of this long text did not finish"),
    ({"degraded": False, "canary_status": "skipped_after_block"}, "the text is too long and its check did not start"),
])
def test_a_text_stopped_unchecked_is_not_reported_as_a_finding(monkeypatch, state, detail):
    verdict = {**EXERCISED, "safe": False, "blocked_by": "input_capacity", "analysis_status": "not_applicable", **state}
    monkeypatch.setattr(adapter, "check_local", Mock(return_value=verdict))
    output = adapter.evaluate(hook(submitted_prompt="A synthetic note"), ENABLED).hook_output()
    assert output["decision"] == "block"
    assert "inspection=unavailable" in output["reason"]
    assert detail in output["reason"]
    assert "not a finding" in output["reason"]


def test_advisory_reaches_the_operator_without_echo(monkeypatch):
    verdict = {**EXERCISED, "advisory": {"flagged": True, "message": "Private fixture"}}
    monkeypatch.setattr(adapter, "check_local", Mock(return_value=verdict))
    output = adapter.evaluate(hook(submitted_prompt="A synthetic note"), ENABLED).hook_output()
    assert output["decision"] == "allow"
    assert "advisory flag" in output["systemMessage"]
    assert "Private fixture" not in output["systemMessage"]


def test_unavailable_transport_allows_without_echo(monkeypatch):
    monkeypatch.setattr(adapter, "check_local", Mock(side_effect=TimeoutError("Private fixture")))
    output = adapter.evaluate(hook(submitted_prompt="A synthetic note"), ENABLED).hook_output()
    assert output["decision"] == "allow"
    assert "inspection=unavailable" in output["systemMessage"]
    assert "Private fixture" not in output["systemMessage"]


@pytest.mark.parametrize("local_config", [None, b"{", b'{"enabled":true,"port":0,"record_status":true}'])
def test_missing_or_invalid_local_config_is_uninspected(monkeypatch, tmp_path, capsys, local_config):
    installation = tmp_path / "installed"
    installation.mkdir()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    adapter.write_config(workspace / "screening-config.json", ENABLED)
    if local_config is not None:
        path = installation / "screening-config.json"
        path.write_bytes(local_config)
        path.chmod(0o600)

    monkeypatch.chdir(workspace)
    script = str(installation / "screen_submission.py")
    monkeypatch.setattr(adapter, "__file__", script)
    monkeypatch.setattr(sys, "argv", [script])
    monkeypatch.setattr(sys, "stdin", Mock(buffer=BytesIO(hook(submitted_prompt="Fixture"))))
    monkeypatch.setenv("LITTLE_CANARY_QWEN_ENABLED", "1")
    monkeypatch.setenv("LITTLE_CANARY_QWEN_PORT", "12345")
    monkeypatch.setenv("LITTLE_CANARY_QWEN_STATUS", "1")
    check = Mock()
    monkeypatch.setattr(adapter, "check_local", check)

    adapter.main()

    output = json.loads(capsys.readouterr().out)
    assert output["decision"] == "allow" and "inspection=uninspected" in output["systemMessage"]
    assert not (installation / "screening-status.jsonl").exists()
    check.assert_not_called()


def test_enable_and_disable_store_configuration_beside_script(tmp_path):
    path = tmp_path / "screening-config.json"
    adapter.configure(path, ["enable", "--port", "18321", "--record-status"])
    assert adapter.read_config(path) == adapter.ScreeningConfig(enabled=True, port=18321, record_status=True)
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600

    with pytest.raises(SystemExit):
        adapter.configure(path, ["enable", "--port", "65536"])
    assert adapter.read_config(path).port == 18321

    adapter.configure(path, ["disable"])
    assert adapter.read_config(path) == adapter.ScreeningConfig(enabled=False, port=18321, record_status=True)


@pytest.mark.skipif(os.name != "posix", reason="POSIX private file and symlink checks")
def test_rejects_shared_or_linked_configuration(tmp_path):
    config = tmp_path / "regular.json"
    adapter.write_config(config, ENABLED)
    link = tmp_path / "linked.json"
    link.symlink_to(config)
    with pytest.raises(OSError):
        adapter.read_config(link)
    config.chmod(0o644)
    with pytest.raises(ValueError):
        adapter.read_config(config)


def test_transport_posts_the_projection_to_literal_loopback(monkeypatch):
    dial = Mock()
    connection = dial.return_value
    response = connection.getresponse.return_value
    response.status = 200
    response.read.return_value = json.dumps(EXERCISED).encode()
    monkeypatch.setattr(adapter, "HTTPConnection", dial)

    assert adapter.check_local("质检", 18321) == EXERCISED
    dial.assert_called_once_with("127.0.0.1", 18321, timeout=adapter.REQUEST_TIMEOUT_SECONDS)
    connection.request.assert_called_once()
    request = connection.request.call_args
    assert request.args == ("POST", "/check")
    assert json.loads(request.kwargs["body"]) == {"text": "质检"}
    assert request.kwargs["headers"]["X-Little-Canary-Wait-Ms"] == str(adapter.REQUEST_TIMEOUT_SECONDS * 1000)
    connection.close.assert_called_once_with()


def test_transport_leaves_redirect_unavailable(monkeypatch):
    dial = Mock()
    connection = dial.return_value
    connection.getresponse.return_value.status = 302
    monkeypatch.setattr(adapter, "HTTPConnection", dial)
    result = adapter.evaluate(hook(submitted_prompt="Fixture"), ENABLED)
    assert result.decision == "allow" and result.inspection == "unavailable"
    connection.request.assert_called_once()
    connection.close.assert_called_once_with()


def test_utf8_request_allows_a_larger_ascii_escaped_verdict(monkeypatch):
    submitted = "纸质标签" * 2750
    verdict = {**EXERCISED, "safe_input": submitted, "advisory": {"flagged": True}}
    response_body = json.dumps(verdict).encode()
    assert len(submitted.encode()) < adapter.MAX_REQUEST_BYTES < len(response_body)
    connection = Mock()
    response = connection.getresponse.return_value
    response.status = 200
    response.read.side_effect = BytesIO(response_body).read
    monkeypatch.setattr(adapter, "HTTPConnection", Mock(return_value=connection))

    output = adapter.evaluate(hook(submitted_prompt=submitted), ENABLED).hook_output()
    assert "inspection=exercised, route=allow (advisory flag)" in output["systemMessage"]


def test_optional_status_keeps_only_coverage_and_route(tmp_path):
    log = tmp_path / "screening-status.jsonl"
    adapter.append_status(log, adapter.ScreeningResult("uninspected", "no submitted text"))
    adapter.append_status(log, adapter.ScreeningResult("structural-only", "behavioral check skipped", "block"))
    first, second = [json.loads(line) for line in log.read_text().splitlines()]
    assert set(first) == set(second) == {"time", "inspection", "route", "detail"}
    assert (first["inspection"], first["route"]) == ("uninspected", "allow")
    assert (second["inspection"], second["route"]) == ("structural-only", "block")


def test_incomplete_checker_response_warns_and_continues(monkeypatch):
    dial = Mock()
    response = dial.return_value.getresponse.return_value
    response.status = 200
    response.read.return_value = json.dumps(EXERCISED).encode()
    response.length = 1
    monkeypatch.setattr(adapter, "HTTPConnection", dial)
    result = adapter.evaluate(hook(submitted_prompt="Fixture"), ENABLED)
    assert result.decision == "allow" and result.inspection == "unavailable"
