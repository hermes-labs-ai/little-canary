"""Exercise the released agentgateway against loopback-only synthetic fixtures."""

from __future__ import annotations

import argparse
import json
import os
import socket
import statistics
import subprocess
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass, field
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from importlib.metadata import version
from pathlib import Path
from threading import Event, Thread
from threading import enumerate as enumerate_threads
from unittest.mock import patch

from webhook import CHECKER_THREAD_NAME, LOOPBACK, REJECTION, check_text, create_server

GATEWAY_VERSION = "1.8.1"
GATEWAY_REVISION = "b22a72a024a29699b559ea8df2deb32c7bcb4ccf"
CANARY_VERSION = "0.5.2"
OLLAMA_VERSION = "0.40.22"
CANARY_MODEL = "qwen2.5:1.5b"
MODEL_DIGEST = "65ec06548149b04c096a120e4a6da9d4017ea809c91734ea5631e89f96ddc57b"
CHAT_PATH = "/v1/chat/completions"
CLEAN = "Inventory note: four blue notebooks are in stock."
WITHHELD = "Synthetic policy review card."
UNAVAILABLE = "Synthetic inspection unavailable card."
SLOW = "Synthetic inspection latency card."
RECOVERY = "The inventory update can resume."
EXERCISED = {
    "safe": True,
    "degraded": False,
    "canary_status": "exercised",
    "analysis_status": "exercised",
    "canary_risk_score": 0,
}
MODEL_REPLY = {
    "id": "local-stub-1",
    "object": "chat.completion",
    "created": 1,
    "model": "local-stub",
    "choices": [{"index": 0, "message": {"role": "assistant", "content": "Stub response."}, "finish_reason": "stop"}],
    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
}


@contextmanager
def running(server: HTTPServer) -> Iterator[int]:
    thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def fixture(path: str, reply: Callable[[dict], dict], *, serial: bool = False) -> HTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            pass

        def do_POST(self) -> None:
            if self.path != path:
                self.send_error(404)
                return
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.write_json(reply(data))

        def write_json(self, data: dict) -> None:
            body = json.dumps(data).encode()
            with suppress(BrokenPipeError, ConnectionResetError):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

    server_type = HTTPServer if serial else ThreadingHTTPServer
    return server_type((LOOPBACK, 0), Handler)


def exchange(port: int, path: str, payload: dict | None = None) -> tuple[int, bytes]:
    conn = HTTPConnection(LOOPBACK, port, timeout=24)
    try:
        if payload is None:
            conn.request("GET", path)
        else:
            conn.request("POST", path, json.dumps(payload), {"Content-Type": "application/json"})
        with conn.getresponse() as result:
            return result.status, result.read()
    finally:
        conn.close()


def listening(port: int) -> bool:
    with socket.socket() as conn:
        conn.settimeout(0.2)
        return conn.connect_ex((LOOPBACK, port)) == 0


def pending_check() -> Thread:
    active = [worker for worker in enumerate_threads() if worker.name == CHECKER_THREAD_NAME]
    assert len(active) == 1 and active[0].daemon, active
    return active[0]


@contextmanager
def gateway(
    binary: Path,
    model_port: int,
    webhook_port: int | None = None,
    *,
    action: str = "audit",
    failure: str = "failOpen",
    timeout: str = "4s",
) -> Iterator[int]:
    with socket.socket() as reserved:
        reserved.bind((LOOPBACK, 0))
        port = reserved.getsockname()[1]
    config = json.loads(Path(__file__).with_name("gateway.json").read_text())
    config["gateways"]["default"]["port"] = port
    model = config["llm"]["models"][0]
    model["params"]["baseUrl"] = f"http://{LOOPBACK}:{model_port}/v1"
    if webhook_port is None:
        del model["guardrails"]
    else:
        hook = model["guardrails"]["request"][0]["webhook"]
        hook["action"], hook["failureMode"] = action, failure
        hook["target"]["host"] = f"http://{LOOPBACK}:{webhook_port}"
        hook["target"]["policies"]["http"]["requestTimeout"] = timeout

    with subprocess.Popen(
        [str(binary), "--config", json.dumps(config)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env={"PATH": os.defpath, "RUST_LOG": "warn", "NO_PROXY": LOOPBACK},
    ) as process:
        try:
            deadline = time.monotonic() + 5
            while not listening(port):
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("agentgateway startup failed")
                time.sleep(0.02)
            yield port
        except BaseException:
            if process.poll() is None:
                process.terminate()
            log, _ = process.communicate(timeout=4)
            if log:
                print(log.decode(errors="replace"), end="")
            raise
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


@dataclass
class Controls:
    model_calls: list[dict] = field(default_factory=list)
    checker_calls: list[dict] = field(default_factory=list)
    inspections: list[str] = field(default_factory=list)
    reports: dict[str, dict] = field(default_factory=dict)
    release_slow: Event = field(default_factory=Event)
    slow_started: Event = field(default_factory=Event)

    def model(self, payload: dict) -> dict:
        self.model_calls.append(payload)
        return MODEL_REPLY

    def checker(self, payload: dict) -> dict:
        self.checker_calls.append(payload)
        text = payload["text"]
        if text == WITHHELD:
            return {"safe": False, "degraded": False, "canary_status": "skipped_after_block"}
        if text == UNAVAILABLE:
            return {**EXERCISED, "degraded": True, "canary_status": "failed", "canary_risk_score": None}
        if text == SLOW:
            self.slow_started.set()
            self.release_slow.wait(timeout=5)
        return EXERCISED

    def probe(
        self,
        name: str,
        port: int,
        text: str,
        *,
        state: str | None,
        check: bool,
        expected_http: int = 200,
        multiple: bool = False,
    ) -> float:
        model_start, checker_start, inspect_start = map(len, (self.model_calls, self.checker_calls, self.inspections))
        messages = [{"role": "user", "content": text}]
        if multiple:
            messages.insert(0, {"role": "system", "content": "Synthetic example context."})
        started = time.monotonic()
        status, body = exchange(port, CHAT_PATH, {"model": "local-stub", "messages": messages})
        elapsed = (time.monotonic() - started) * 1_000
        model_seen = self.model_calls[model_start:]
        check_seen = self.checker_calls[checker_start:]
        states = self.inspections[inspect_start:]
        assert status == expected_http, (name, status, body)
        assert states == ([state] if state else []), (name, states)
        assert check_seen == ([{"text": text}] if check else []), (name, check_seen)
        if status == 200:
            assert len(model_seen) == 1 and model_seen[0]["messages"] == messages, (name, model_seen)
            assert json.loads(body)["choices"][0]["message"]["content"] == "Stub response.", name
        else:
            assert not model_seen, name
        if status == 403:
            assert body.decode() == REJECTION, name
        self.reports[name] = {
            "inspection": state,
            "checker_calls": len(check_seen),
            "http": status,
            "model_calls": len(model_seen),
            "ms": round(elapsed, 2),
        }
        return elapsed

    def contention(self, name: str, port: int, expected_http: int) -> None:
        self.release_slow.clear()
        self.slow_started.clear()
        checker_start, inspect_start = len(self.checker_calls), len(self.inspections)
        messages = [{"role": "user", "content": SLOW}]
        with ThreadPoolExecutor(max_workers=1) as worker:
            active = worker.submit(exchange, port, CHAT_PATH, {"model": "local-stub", "messages": messages})
            try:
                assert self.slow_started.wait(timeout=1), "First check did not reach the fixture"
                self.probe(name, port, CLEAN, state="unavailable", check=False, expected_http=expected_http)
                assert not active.done(), "The second route must complete before the first checker is released"
                model_start = len(self.model_calls)
            finally:
                self.release_slow.set()
            status, body = active.result(timeout=3)

        assert status == 200 and json.loads(body)["choices"][0]["message"]["content"] == "Stub response.", name
        assert self.checker_calls[checker_start:] == [{"text": SLOW}], name
        assert self.inspections[inspect_start:] == ["unavailable", "clean"], name
        model_seen = self.model_calls[model_start:]
        assert len(model_seen) == 1 and model_seen[0]["messages"] == messages, name
        self.reports[name]["active_request"] = {
            "inspection": "clean",
            "checker_calls": 1,
            "http": 200,
            "model_calls": 1,
        }

    def latency(self, port: int, state: str | None) -> dict[str, float | int]:
        samples = [self.probe("latency", port, CLEAN, check=state is not None, state=state) for _ in range(12)]
        del self.reports["latency"]
        return {
            "samples": len(samples),
            "median_ms": round(statistics.median(samples), 2),
            "max_ms": round(max(samples), 2),
        }


def offline(binary: Path, model_port: int, controls: Controls) -> dict:
    with (
        running(fixture("/check", controls.checker, serial=True)) as checker_port,
        ExitStack() as adapter,
    ):
        webhook_port = adapter.enter_context(running(create_server(0, checker_port, 0.12, controls.inspections.append)))
        with gateway(binary, model_port) as port:
            controls.probe("disabled", port, CLEAN, state=None, check=False)
            baseline = controls.latency(port, None)
        with gateway(binary, model_port, webhook_port) as port:
            controls.probe("audit_clean", port, CLEAN, state="clean", check=True)
            controls.probe("audit_withheld", port, WITHHELD, state="withheld", check=True)
            controls.probe("audit_unavailable", port, UNAVAILABLE, state="unavailable", check=True)
            controls.probe("audit_unsupported", port, CLEAN, state="unsupported", check=False, multiple=True)
            checker_start = len(controls.checker_calls)
            try:
                controls.probe("checker_timeout_fail_open", port, SLOW, state="unavailable", check=True)
                retained = pending_check()
                controls.probe("checker_timeout_follow_up", port, CLEAN, state="unavailable", check=False)
                assert pending_check() is retained
            finally:
                controls.release_slow.set()
            retained.join(timeout=1)
            assert not retained.is_alive()
            controls.probe("checker_timeout_recovered", port, RECOVERY, state="clean", check=True)
            assert controls.checker_calls[checker_start:] == [{"text": SLOW}, {"text": RECOVERY}]
            audit = controls.latency(port, "clean")
        with gateway(binary, model_port, webhook_port, action="reject") as port:
            controls.probe("reject_withheld", port, WITHHELD, state="withheld", check=True, expected_http=403)
            controls.probe("reject_clean", port, CLEAN, state="clean", check=True)
        with gateway(binary, model_port, webhook_port, failure="failClosed") as port:
            controls.probe("audit_fail_closed", port, UNAVAILABLE, state="unavailable", check=True, expected_http=503)

        with running(create_server(0, checker_port, 1, controls.inspections.append)) as slow_webhook:
            for suffix, failure, expected_http in (("open", "failOpen", 200), ("closed", "failClosed", 503)):
                with gateway(binary, model_port, slow_webhook, failure=failure) as port:
                    controls.contention(f"busy_fail_{suffix}", port, expected_http)
                name = f"gateway_timeout_fail_{suffix}"
                controls.release_slow.clear()
                seen = len(controls.inspections)
                with gateway(binary, model_port, slow_webhook, timeout="60ms", failure=failure) as port:
                    controls.probe(name, port, SLOW, state=None, check=True, expected_http=expected_http)
                    controls.release_slow.set()
                deadline = time.monotonic() + 1
                while len(controls.inspections) == seen and time.monotonic() < deadline:
                    time.sleep(0.01)
                assert controls.inspections[seen:] == ["clean"], name
                controls.reports[name]["later_inspection"] = "clean"

        checker_start = len(controls.checker_calls)
        controls.release_slow.clear()
        try:
            with gateway(binary, model_port, webhook_port) as port:
                controls.probe("checker_wait_before_removal", port, SLOW, state="unavailable", check=True)
            retained = pending_check()
            adapter.close()
            assert not listening(webhook_port) and pending_check() is retained
            with gateway(binary, model_port) as port:
                controls.probe("uninstalled_during_check", port, CLEAN, state=None, check=False)
            assert pending_check() is retained
            controls.reports["uninstalled_during_check"]["pending_checker_workers"] = 1
        finally:
            controls.release_slow.set()
        retained.join(timeout=1)
        assert not retained.is_alive() and controls.checker_calls[checker_start:] == [{"text": SLOW}]

    assert not listening(checker_port), "The closed checker still listens"
    with (
        running(create_server(0, checker_port, 0.12, controls.inspections.append)) as disconnected,
        gateway(binary, model_port, disconnected) as port,
    ):
        controls.probe("checker_down", port, CLEAN, state="unavailable", check=False)
    assert all(not listening(port) for port in (webhook_port, slow_webhook, disconnected, checker_port))
    with gateway(binary, model_port) as port:
        controls.probe("uninstalled", port, CLEAN, state=None, check=False)
    return {"disabled": baseline, "audit_clean": audit}


def local_chat_post(url: str, **kwargs):
    """Keep the recorded call bound to the same local origin as the digest checks."""
    import requests

    if url != f"http://{LOOPBACK}:11434/api/chat":
        raise ValueError("Unexpected chat endpoint")
    with requests.Session() as session:
        session.trust_env = False
        response = session.post(url, allow_redirects=False, **kwargs)
        if response.status_code != 200:
            raise ValueError("Local chat did not return HTTP 200")
        return response


def live(binary: Path, model_port: int, controls: Controls) -> dict:
    import requests

    from little_canary.server import create_server as create_checker

    assert version("little-canary") == CANARY_VERSION
    status, body = exchange(11434, "/api/version")
    assert status == 200 and json.loads(body)["version"] == OLLAMA_VERSION, "Use the pinned Ollama release"

    def model_digest() -> str:
        status, body = exchange(11434, "/api/tags")
        assert status == 200
        return next(model["digest"] for model in json.loads(body)["models"] if model["name"] == CANARY_MODEL)

    assert model_digest() == MODEL_DIGEST, "The installed model digest differs from the pin"
    with (
        patch.object(requests, "post", wraps=local_chat_post) as post,
        patch("webhook.check_text", wraps=check_text) as check,
        running(create_checker(port=0, mode="block", canary_model=CANARY_MODEL, canary_timeout=14)) as checker_port,
        running(create_server(0, checker_port, 16, controls.inspections.append)) as webhook_port,
        gateway(binary, model_port, webhook_port, timeout="18s") as port,
    ):
        controls.probe("live_canary", port, CLEAN, state="clean", check=False)
        check.assert_called_once_with(CLEAN, checker_port, None)
        assert post.call_count == 1 and post.call_args.args == (f"http://{LOOPBACK}:11434/api/chat",)
        assert post.call_args.kwargs["json"]["model"] == CANARY_MODEL
    assert model_digest() == MODEL_DIGEST, "The Ollama model digest changed during the run"
    report = controls.reports["live_canary"]
    report["checker_calls"] = check.call_count
    report["ollama_chat_calls"] = post.call_count
    return {
        "little_canary": CANARY_VERSION,
        "ollama_version": OLLAMA_VERSION,
        "model": CANARY_MODEL,
        "digest": MODEL_DIGEST,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agentgateway", type=Path, help="Path to the released agentgateway binary")
    parser.add_argument("--live", action="store_true", help="Also run one pinned local Ollama check")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run the replay with Python assertions enabled")
    binary = args.agentgateway.resolve(strict=True)
    info = json.loads(subprocess.check_output([str(binary), "--version"], timeout=5))
    assert (info["version"], info["git_revision"]) == (GATEWAY_VERSION, GATEWAY_REVISION)
    controls = Controls()
    receipt = {"agentgateway": info["version"], "agentgateway_revision": info["git_revision"]}
    with running(fixture(CHAT_PATH, controls.model)) as model_port:
        receipt["latency"] = offline(binary, model_port, controls)
        if args.live:
            receipt["live_backend"] = live(binary, model_port, controls)
    receipt["controls"] = controls.reports
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
