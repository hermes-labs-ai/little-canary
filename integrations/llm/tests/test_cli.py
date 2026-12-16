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
    state = SimpleNamespace(status_code=200, calls=[], reply=json.dumps(COMPLETE_REPLY).encode())

    def connect(host, port, *, timeout):
        def request(method, path, body, headers):
            state.calls.append((host, port, method, path, json.loads(body), headers, timeout))

        return SimpleNamespace(
            request=request,
            getresponse=lambda: SimpleNamespace(status=state.status_code, read=lambda: state.reply, close=lambda: None),
            close=lambda: None,
        )

    monkeypatch.setattr("llm_little_canary_ollama.HTTPConnection", connect)
    return state


@contextmanager
def loopback_server(*, redirect_to=None):
    paths = []
    body = json.dumps(COMPLETE_REPLY).encode()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            paths.append(self.path)
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if redirect_to is not None:
                self.send_response(307)
                self.send_header("Location", redirect_to)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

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


def test_clean_forwards_input_to_canary_without_echoing_it(backend, caplog):
    result = CliRunner().invoke(cli, ["little-canary", "--stdin", "--ollama-port", "11842"], input=INPUT.encode())

    assert (result.exit_code, result.stdout, result.stderr) == (0, "PASS\n", "")
    [(host, port, method, path, payload, headers, timeout)] = backend.calls
    assert (host, port, method, path) == ("127.0.0.1", 11842, "POST", "/api/chat")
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
    assert len(backend.calls) == 1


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
    assert ollama_paths == ["/api/chat"]
    assert proxy_paths == []
    assert {name: os.environ[name] for name in proxy_settings} == proxy_settings


def test_loopback_redirect_is_degraded_without_contacting_next_endpoint():
    with (
        loopback_server() as (other_port, other_paths),
        loopback_server(redirect_to=f"http://127.0.0.1:{other_port}/api/chat") as (ollama_port, ollama_paths),
    ):
        result = CliRunner().invoke(cli, ["little-canary", "--stdin", "--ollama-port", str(ollama_port)], input=INPUT)

    assert (result.exit_code, result.stdout, result.stderr) == (3, "DEGRADED\n", "")
    assert ollama_paths == ["/api/chat"]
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
    ],
)
def test_invalid_input_never_calls_the_backend(backend, options, input_bytes, error):
    result = CliRunner().invoke(cli, ["little-canary", *options], input=input_bytes)

    assert result.exit_code == 2
    assert result.stdout == ""
    assert error in result.stderr
    assert INPUT.strip() not in result.stderr
    assert backend.calls == []
