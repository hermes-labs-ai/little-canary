"""Synthetic Ollama fixture and exact-release Fox transport smoke test."""

import json
import os
import shutil
import socket
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from inspect import unwrap
from pathlib import Path


def serve(address, trace_path):
    class Fixture(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200 if self.path == "/ready" else 404)
            self.end_headers()

        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            user_message = payload["messages"][-1]["content"]
            with trace_path.open("a") as trace:
                json.dump([self.path, payload["model"], user_message], trace)
                trace.write("\n")
            if user_message == "Summarize the second meeting.":
                self.send_response(307)
                self.send_header("Location", "/unexpected-redirect")
                self.end_headers()
                return
            response = json.dumps({"done": True, "done_reason": "stop", "message": {"content": "Meeting summary."}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, *_args):
            pass

    with HTTPServer((address, 11434), Fixture) as server:
        server.serve_forever()


def exercise(mode):
    version = Path("/app/version.txt").read_text().strip()
    assert version.removeprefix("v") == "0.9.0", version
    assert socket.gethostbyname("host.docker.internal") == os.environ["FOX_EXPECTED_GATEWAY"]
    assert os.environ.get("LITTLE_CANARY_OLLAMA_DOCKER_HOST", "") == ("" if mode == "loopback" else "1")

    home = Path(os.environ["HERMES_HOME"])
    plugin = home / "plugins/little-canary"
    shutil.copytree("/proof/integrations/hermes-agent", plugin)
    (home / "config.yaml").write_text("plugins:\n  enabled:\n    - little-canary\n")

    app_source = "/app/hermes-agent"
    if app_source not in sys.path:
        sys.path.insert(0, app_source)
    from hermes_cli.plugins import get_plugin_manager

    manager = get_plugin_manager()
    manager.discover_and_load()
    for hook in ("pre_llm_call", "pre_tool_call", "on_session_end"):
        assert manager._hooks.get(hook), f"Missing Hermes hook {hook}"

    def screen(turn, message, degraded):
        identifiers = {"session_id": "fox-transport-proof", "turn_id": turn}
        contexts = manager.invoke_hook("pre_llm_call", user_message=message, **identifiers)
        notes = [r.get("context", "") for r in contexts if isinstance(r, dict)]
        assert any("DEGRADED" in note for note in notes) == degraded, (turn, notes)
        tool_decisions = manager.invoke_hook("pre_tool_call", tool_name="read", args={}, **identifiers)
        assert not any(isinstance(r, dict) and r.get("action") == "block" for r in tool_decisions)
        print(f"{mode}: {turn}, degraded={degraded}, tools available")

    if mode == "live-model":
        message = "What is 2 + 2?"
        screen("live-model", message, degraded=False)
        callbacks = [unwrap(cb) for cb in manager.iter_hook_callbacks("pre_llm_call")]
        plugins = [cb.__self__ for cb in callbacks if type(getattr(cb, "__self__", None)).__name__ == "LittleCanaryHermesPlugin"]
        assert len(plugins) == 1
        plugin = plugins[0]
        adapter = sys.modules[type(plugin).__module__]
        outcome = plugin.store.get(adapter.turn_key("fox-transport-proof", "live-model"))
        assert outcome is not None and outcome.disposition == "PASS", outcome
        assert outcome.screened_chars == len(message) and outcome.risk_score is not None, outcome
        print("Live Ollama model produced a scored PASS through the native Fox Hermes turn hook.")
        return

    screen("initial", "Summarize the meeting notes.", degraded=(mode == "loopback"))
    if mode == "docker-host":
        screen("redirect", "Summarize the second meeting.", degraded=True)


def verify(trace_path):
    records = [json.loads(line) for line in trace_path.read_text().splitlines()]
    expected = [
        ["/api/chat", "qwen2.5:1.5b", "Summarize the meeting notes."],
        ["/api/chat", "qwen2.5:1.5b", "Summarize the second meeting."],
    ]
    assert records == expected, records
    print("Fox v0.9.0 sent only the two expected synthetic canary requests. The redirect was not followed.")


if __name__ == "__main__":
    command = sys.argv[1]
    if command == "serve":
        serve(sys.argv[2], Path(sys.argv[3]))
    elif command == "exercise":
        exercise(sys.argv[2])
    elif command == "verify":
        verify(Path(sys.argv[2]))
    else:
        raise SystemExit(f"Unknown command: {command}")
