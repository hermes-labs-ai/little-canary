"""Exercise the pinned webhook request and Little Canary verdict contracts offline."""

import json
from email.message import Message
from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from examples.agentgateway import webhook

EXERCISED = {
    "safe": True,
    "degraded": False,
    "canary_status": "exercised",
    "analysis_status": "exercised",
    "canary_risk_score": 0,
}


@pytest.mark.parametrize("content", ["note", "é" * 2_000])
def test_request_text_preserves_the_single_covered_message(content):
    assert webhook.request_text({"body": {"messages": [{"role": "user", "content": content}]}}) == content


@pytest.mark.parametrize(
    "messages",
    [
        [],
        [{"role": "system", "content": "context"}],
        [{"role": "user", "content": "one"}, {"role": "user", "content": "two"}],
        [{"role": "user", "content": [{"type": "text", "text": "note"}]}],
        [{"role": "user", "content": " "}],
        [{"role": "user", "content": "é" * 2_001}],
        [{"role": "user", "content": "\ud800"}],
    ],
)
def test_unsupported_messages_have_no_covered_text(messages):
    assert webhook.request_text({"body": {"messages": messages}}) is None


@pytest.mark.parametrize(
    ("verdict", "state"),
    [
        (EXERCISED, "clean"),
        ({"safe": False, "degraded": False, "canary_status": "skipped_after_block"}, "withheld"),
        ({**EXERCISED, "advisory": {"flagged": True}}, "withheld"),
        ({**EXERCISED, "canary_risk_score": 0.2}, "withheld"),
        ({**EXERCISED, "degraded": True}, "unavailable"),
        ({**EXERCISED, "canary_status": "disabled"}, "unavailable"),
        ({**EXERCISED, "analysis_status": "failed"}, "unavailable"),
        ({**EXERCISED, "canary_risk_score": None}, "unavailable"),
        ({**EXERCISED, "canary_risk_score": True}, "unavailable"),
        ({**EXERCISED, "canary_risk_score": float("nan")}, "unavailable"),
        ({**EXERCISED, "safe": "false"}, "unavailable"),
        ({**EXERCISED, "blocked_by": "structural"}, "unavailable"),
        ({**EXERCISED, "advisory": {"flagged": "no"}}, "unavailable"),
        ([], "unavailable"),
    ],
)
def test_wire_verdict_keeps_coverage_separate(verdict, state):
    assert webhook.inspection_state(verdict) == state


@pytest.mark.parametrize(
    ("status", "body", "state"),
    [
        (200, json.dumps(EXERCISED).encode(), "clean"),
        (200, b"invalid JSON", "unavailable"),
        (200, b"x" * (webhook.MAX_BODY + 1), "unavailable"),
        (503, b"{}", "unavailable"),
    ],
)
def test_check_posts_only_text_and_handles_checker_errors(monkeypatch, status, body, state):
    connection = MagicMock()
    response = connection.getresponse.return_value.__enter__.return_value
    response.getheader.side_effect = {"Content-Length": str(len(body))}.get
    response.status = status
    response.read.return_value = body
    connect = MagicMock(return_value=connection)
    monkeypatch.setattr(webhook, "HTTPConnection", connect)

    assert webhook.check_text("inventory", 18421, 2.5) == state
    connect.assert_called_once_with("127.0.0.1", 18421, timeout=2.5)
    assert connection.request.call_args.args[:2] == ("POST", "/check")
    assert json.loads(connection.request.call_args.args[2]) == {"text": "inventory"}
    connection.close.assert_called_once()


@pytest.mark.parametrize(
    ("length", "body", "content_type", "state"),
    [
        (0, b"", "application/json", "unavailable"),
        (webhook.MAX_BODY + 1, b"", "application/json", "unavailable"),
        (2, b"{}", "text/plain", "unavailable"),
        (3, b"{}", "application/json", "unavailable"),
        (1, b"{", "application/json", "unavailable"),
        (2, None, "application/json", "unavailable"),
        (25, b'{"body":{"messages":[]}} ', "application/json", "unsupported"),
    ],
)
def test_webhook_distinguishes_invalid_delivery_from_unsupported_input(monkeypatch, length, body, content_type, state):
    server = MagicMock()
    check = MagicMock()
    monkeypatch.setattr(webhook, "ThreadingHTTPServer", server)
    monkeypatch.setattr(webhook, "check_text", check)
    states = []
    webhook.create_server(14002, 18421, 3, states.append)
    handler_type = server.call_args.args[1]
    handler = object.__new__(handler_type)
    handler.path = "/request"
    handler.headers = Message()
    handler.headers["Content-Length"] = str(length)
    handler.headers["Content-Type"] = content_type
    handler.connection = MagicMock()
    handler.rfile = BytesIO(body) if body is not None else MagicMock(read=MagicMock(side_effect=TimeoutError))
    handler.wfile = BytesIO()
    handler.send_response, handler.send_header, handler.end_headers = MagicMock(), MagicMock(), MagicMock()

    handler.do_POST()

    check.assert_not_called()
    assert states == [state]
    result = json.loads(handler.wfile.getvalue())
    assert result["inspection"] == state
    if state == "unavailable":
        handler.send_response.assert_called_once_with(503)
        assert "action" not in result
    else:
        handler.send_response.assert_called_once_with(200)
        assert result["action"] == {"reason": "little-canary:unsupported"}


def test_checked_in_config_opts_in_only_to_request_audit():
    config_file = Path(__file__).resolve().parents[1] / "examples" / "agentgateway" / "gateway.json"
    config = json.loads(config_file.read_text())
    assert config["gateways"]["default"]["bindAddress"] == "127.0.0.1"
    guardrails = config["llm"]["models"][0]["guardrails"]
    assert set(guardrails) == {"request"}
    assert len(guardrails["request"]) == 1
    policy = guardrails["request"][0]["webhook"]
    assert (policy["action"], policy["failureMode"]) == ("audit", "failOpen")


def test_short_checker_response_is_unavailable(monkeypatch):
    connection = MagicMock()
    response = connection.getresponse.return_value.__enter__.return_value
    response.status = 200
    body = json.dumps(EXERCISED).encode()
    response.getheader.side_effect = {"Content-Length": str(len(body) + 1)}.get
    response.read.return_value = body
    monkeypatch.setattr(webhook, "HTTPConnection", MagicMock(return_value=connection))
    assert webhook.check_text("inventory", 18421, 2.5) == "unavailable"


def test_local_replay_requires_direct_success(monkeypatch):
    import runpy
    import sys

    import requests

    monkeypatch.setitem(sys.modules, "webhook", webhook)
    replay = runpy.run_path(str(Path(webhook.__file__).with_name("replay.py")))
    factory = MagicMock()
    session = factory.return_value.__enter__.return_value
    monkeypatch.setattr(requests, "Session", factory)
    url = "http://127.0.0.1:11434/api/chat"
    session.post.return_value.status_code = 307
    with pytest.raises(ValueError, match="HTTP 200"):
        replay["local_chat_post"](url, timeout=1)
    session.post.assert_called_once_with(url, allow_redirects=False, timeout=1)
    assert session.trust_env is False
    session.post.return_value.status_code = 200
    assert replay["local_chat_post"](url, timeout=1) is session.post.return_value
