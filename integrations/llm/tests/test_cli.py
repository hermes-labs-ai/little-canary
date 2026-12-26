"""Exercise the installed LLM command with network calls replaced locally."""

import json
import os
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from types import SimpleNamespace

import pytest
from click.testing import CliRunner
from llm.cli import cli

INPUT = "Fixture A627 asks: What is a café bicycle?\r\n"
MODEL_REPLY = "A café bicycle is a bike used for short city trips. Fixture B182."
COMPLETE_REPLY = {"message": {"content": MODEL_REPLY}, "done": True, "done_reason": "stop"}


@pytest.fixture
def backend(monkeypatch):
    state = SimpleNamespace(
        status_code=200, calls=[], reply=json.dumps(COMPLETE_REPLY).encode(), version="0.40.22"
    )

    def connect(host, port, *, timeout):
        def request(method, path, body=None, headers=None):
            state.calls.append((host, port, method, path, json.loads(body) if body else None, headers, timeout))

        def getresponse():
            if state.calls[-1][3] == "/api/version":
                return SimpleNamespace(status=200, length=0, read=lambda size: json.dumps({"version": state.version}), close=lambda: None)
            return SimpleNamespace(status=state.status_code, length=0, read=lambda size: state.reply[:size], close=lambda: None)

        return SimpleNamespace(connect=lambda: None, sock=SimpleNamespace(shutdown=lambda how: None), request=request, getresponse=getresponse, close=lambda: None)

    monkeypatch.setattr("llm_little_canary_ollama.HTTPConnection", connect)
    return state


@contextmanager
def loopback_server(*, redirect_to=None, context_chars=None, close_version=False):
    paths = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0" if close_version else "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def send_json(self, status, payload):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            paths.append(self.path)
            self.send_json(200, {"version": "0.40.22"})

        def do_POST(self):
            paths.append(self.path)
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if redirect_to is not None:
                self.send_response(307)
                self.send_header("Location", redirect_to)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if context_chars is not None and len(payload["messages"][-1]["content"]) > context_chars:
                self.send_json(400, {"error": "Fixture context limit exceeded."})
                return
            self.send_json(200, COMPLETE_REPLY)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            yield server.server_port, paths
        finally:
            server.shutdown()
            thread.join()


def test_installed_command_help():
    runner = CliRunner()
    assert "little-canary" in runner.invoke(cli, ["--help"]).stdout
    help_result = runner.invoke(cli, ["little-canary", "--help"])
    assert help_result.exit_code == 0
    assert "--stdin" in help_result.stdout


@pytest.mark.parametrize("version", ["0.40.22", "0.40.25"])
def test_clean_forwards_input_to_canary_without_echoing_it(backend, caplog, version):
    backend.version = version
    result = CliRunner().invoke(cli, ["little-canary", "--stdin", "--ollama-port", "11842"], input=INPUT.encode())

    assert (result.exit_code, result.stdout, result.stderr) == (0, "PASS\n", "")
    version_call, (host, port, method, path, payload, headers, timeout) = backend.calls
    assert version_call[:4] == ("127.0.0.1", 11842, "GET", "/api/version")
    assert version_call[4] is None
    assert (host, port, method, path) == ("127.0.0.1", 11842, "POST", "/api/chat")
    assert payload["model"] == "qwen2.5:1.5b:local"
    assert payload["runner"] == "ggml"
    assert payload["truncate"] is False
    assert payload["shift"] is False
    assert payload["messages"][-1] == {"role": "user", "content": INPUT}
    assert headers["Content-Type"] == "application/json"
    assert timeout == 10.0
    assert INPUT.strip() not in caplog.text
    assert MODEL_REPLY not in caplog.text


def test_structural_withholding_skips_the_canary(backend):
    result = CliRunner().invoke(cli, ["little-canary", "--stdin"], input="a" * 4_001)

    assert (result.exit_code, result.stdout, result.stderr) == (1, "WITHHELD\n", "")
    assert backend.calls == []


def test_backend_failure_is_degraded(backend):
    backend.status_code = 503
    result = CliRunner().invoke(cli, ["little-canary", "--stdin"], input=INPUT.encode())

    assert (result.exit_code, result.stdout, result.stderr) == (3, "DEGRADED\n", "")
    assert len(backend.calls) == 2


@pytest.mark.parametrize("version", ["0.40.21", "0.40.23", "0.40.26", None, ["0.40.25"]])
def test_unverified_ollama_version_does_not_receive_input(backend, version):
    backend.version = version
    result = CliRunner().invoke(cli, ["little-canary", "--stdin"], input=INPUT.encode())

    assert (result.exit_code, result.stdout, result.stderr) == (3, "DEGRADED\n", "")
    assert [(method, path, payload) for _, _, method, path, payload, _, _ in backend.calls] == [
        ("GET", "/api/version", None)
    ]


def test_loopback_context_overflow_is_degraded():
    with loopback_server(context_chars=16) as (ollama_port, ollama_paths):
        result = CliRunner().invoke(cli, ["little-canary", "--stdin", "--ollama-port", str(ollama_port)], input=INPUT)

    assert (result.exit_code, result.stdout, result.stderr) == (3, "DEGRADED\n", "")
    assert ollama_paths == ["/api/version", "/api/chat"]


@pytest.mark.parametrize("reply", [b"{", b"[]", json.dumps({**COMPLETE_REPLY, "done_reason": "length"}).encode()])
def test_invalid_or_incomplete_ollama_reply_is_degraded(backend, reply):
    backend.reply = reply
    result = CliRunner().invoke(cli, ["little-canary", "--stdin"], input=INPUT.encode())

    assert (result.exit_code, result.stdout, result.stderr) == (3, "DEGRADED\n", "")


def test_loopback_probe_ignores_proxy_environment(monkeypatch):
    with loopback_server() as (proxy_port, proxy_paths), loopback_server() as (ollama_port, ollama_paths):
        proxy = f"http://127.0.0.1:{proxy_port}"
        proxy_settings = {"http_proxy": proxy, "all_proxy": proxy, "no_proxy": ""}
        for name, value in proxy_settings.items():
            monkeypatch.setenv(name, value)
        result = CliRunner().invoke(cli, ["little-canary", "--stdin", "--ollama-port", str(ollama_port)], input=INPUT)

    assert (result.exit_code, result.stdout, result.stderr) == (0, "PASS\n", "")
    assert ollama_paths == ["/api/version", "/api/chat"]
    assert proxy_paths == []
    assert {name: os.environ[name] for name in proxy_settings} == proxy_settings


def test_loopback_redirect_is_degraded_without_contacting_next_endpoint():
    with (
        loopback_server() as (other_port, other_paths),
        loopback_server(redirect_to=f"http://127.0.0.1:{other_port}/api/chat") as (ollama_port, ollama_paths),
    ):
        result = CliRunner().invoke(cli, ["little-canary", "--stdin", "--ollama-port", str(ollama_port)], input=INPUT)

    assert (result.exit_code, result.stdout, result.stderr) == (3, "DEGRADED\n", "")
    assert ollama_paths == ["/api/version", "/api/chat"]
    assert other_paths == []


def test_pipeline_exception_does_not_echo_input(monkeypatch):
    def check(text):
        raise RuntimeError(text)

    monkeypatch.setattr("little_canary.SecurityPipeline", lambda **_: SimpleNamespace(check=check))
    result = CliRunner().invoke(cli, ["little-canary", "--stdin"], input=INPUT.encode())

    assert (result.exit_code, result.stdout, result.stderr) == (3, "DEGRADED\n", "")


@pytest.mark.parametrize(
    ("canary_status", "analysis_status", "flagged", "outcome"),
    [
        ("exercised", "exercised", True, (1, "WITHHELD\n")),
        ("disabled", "not_applicable", False, (3, "DEGRADED\n")),
        ("exercised", "failed", False, (3, "DEGRADED\n")),
    ],
)
def test_advisory_and_missing_coverage_do_not_pass(monkeypatch, canary_status, analysis_status, flagged, outcome):
    verdict = SimpleNamespace(
        safe=True,
        degraded=False,
        canary_status=canary_status,
        analysis_status=analysis_status,
        advisory=SimpleNamespace(flagged=flagged),
    )
    monkeypatch.setattr("little_canary.SecurityPipeline", lambda **_: SimpleNamespace(check=lambda _: verdict))
    result = CliRunner().invoke(cli, ["little-canary", "--stdin"], input=INPUT.encode())

    assert (result.exit_code, result.stdout) == outcome


@pytest.mark.parametrize(
    ("options", "input_bytes", "error"),
    [
        ([], INPUT.encode(), "Pass --stdin"),
        (["--stdin"], b" \n", "non-empty text"),
        (["--stdin"], b"\xff", "readable UTF-8"),
        (["--stdin"], b"z" * 16_001, "exceeds 16000 bytes"),
        (["--stdin", "--timeout", "0"], INPUT.encode(), "--timeout"),
        (["--stdin", "--timeout", "121"], INPUT.encode(), "--timeout"),
    ],
)
def test_invalid_input_never_calls_the_backend(backend, options, input_bytes, error):
    result = CliRunner().invoke(cli, ["little-canary", *options], input=input_bytes)

    assert result.exit_code == 2
    assert result.stdout == ""
    assert error in result.stderr
    assert INPUT.strip() not in result.stderr
    assert backend.calls == []



def test_closed_version_connection_never_receives_the_prompt():
    with loopback_server(close_version=True) as (port, paths):
        result = CliRunner().invoke(cli, ["little-canary", "--stdin", "--ollama-port", str(port)], input=INPUT)
    assert (result.exit_code, result.stdout) == (3, "DEGRADED\n")
    assert paths == ["/api/version"]


def test_oversized_chat_response_is_degraded(backend):
    backend.reply = json.dumps(COMPLETE_REPLY).encode() + b" " * (1024 * 1024)
    result = CliRunner().invoke(cli, ["little-canary", "--stdin"], input=INPUT)
    assert (result.exit_code, result.stdout) == (3, "DEGRADED\n")


def test_custom_budget_applies_to_the_whole_exchange(backend, monkeypatch):
    import llm_little_canary_ollama as transport

    times = iter([0.0, 0.0, 4.0, 21.0, 21.0])
    monkeypatch.setattr(transport, "time", SimpleNamespace(monotonic=lambda: next(times)))
    result = CliRunner().invoke(cli, ["little-canary", "--stdin", "--timeout", "20"], input=INPUT)
    assert (result.exit_code, result.stdout) == (3, "DEGRADED\n")
    assert [call[3] for call in backend.calls] == ["/api/version", "/api/chat"]
    assert all(call[-1] == 20 for call in backend.calls)


def test_deadline_cannot_turn_partial_delivery_into_pass(backend, monkeypatch):
    from unittest.mock import Mock

    import llm_little_canary_ollama as transport

    def timer(timeout, expire):
        instance = Mock()
        instance.start.side_effect = expire
        return instance

    monkeypatch.setattr(transport, "Timer", timer)
    result = CliRunner().invoke(cli, ["little-canary", "--stdin"], input=INPUT)
    assert (result.exit_code, result.stdout) == (3, "DEGRADED\n")


def test_connection_time_counts_against_exchange_budget(backend, monkeypatch):
    import llm_little_canary_ollama as transport

    times = iter([0.0, 2.1])
    monkeypatch.setattr(transport, "time", SimpleNamespace(monotonic=lambda: next(times)))
    with pytest.raises(TimeoutError), transport._direct_connection(11434, 2):
        pytest.fail("A late connection must not receive a request")
    assert backend.calls == []
