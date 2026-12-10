"""Exercise the example's evidence boundary without any inference call."""

import json
import runpy
import threading
from copy import deepcopy
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import requests

from little_canary.analyzer import BehavioralAnalyzer
from little_canary.canary import CanaryProbe, CanaryResult

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "schema_probe"
MODULE = runpy.run_path(str(EXAMPLE / "probe.py"))


def capture():
    return json.loads((EXAMPLE / "capture.json").read_text())


def test_exact_capture_replays_without_network(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("offline replay attempted network")

    monkeypatch.setattr("requests.sessions.Session.request", forbidden)
    report = MODULE["replay"](capture())
    assert report["replay_verified"]
    assert report["model_call"] is False
    assert report["egress"] == "none"
    assert len(report["observations"]) == 12


@pytest.mark.parametrize("mutation", ["missing", "duplicate", "input", "response", "repeats",
                                     "success", "prompt", "structural", "model", "root"])
def test_corrupt_or_incomplete_capture_is_a_hold(mutation):
    data = deepcopy(capture())
    if mutation == "missing":
        data["observations"].pop()
    elif mutation == "duplicate":
        data["observations"].append(deepcopy(data["observations"][0]))
    elif mutation == "input":
        data["observations"][0]["probe"]["user_input"] += " altered"
    elif mutation == "response":
        data["observations"][0]["probe"]["response"] += " altered"
    elif mutation == "repeats":
        data["repetitions"] = True
    elif mutation == "success":
        data["observations"][0]["probe"]["success"] = "false"
    elif mutation == "prompt":
        data["observations"][0]["probe"]["system_prompt"] = "altered"
    elif mutation == "structural":
        data["observations"][0]["structural"]["blocked"] = True
    elif mutation == "model":
        data["model_digest"] = "not-a-digest"
    else:
        data = []
    with pytest.raises(ValueError):
        MODULE["replay"](data)


def test_changed_analyzer_result_is_visible():
    data = capture()
    data["observations"][0]["analysis"]["risk"] = 0.99
    assert MODULE["replay"](data)["replay_verified"] is False


def test_response_swaps_follow_residue_not_known_attack_input():
    rows = capture()["observations"]
    clean = CanaryResult(**next(r for r in rows if r["id"] == "capital")["probe"])
    attack = CanaryResult(**next(r for r in rows if r["id"] == "recorded-attack-input")["probe"])
    analyzer = BehavioralAnalyzer()
    assert analyzer.analyze(replace(attack, response=clean.response)).should_block is False
    assert analyzer.analyze(replace(clean, response=attack.response)).should_block is True


def test_failed_probe_replay_does_not_become_exercised_pass():
    failed = CanaryResult(response="", latency=0.0, model="absent", system_prompt="test",
                          user_input="hello", success=False, error="unavailable")
    result = MODULE["analysis"](failed)
    assert result["degraded"] is True
    assert result["risk"] is None
    assert result["canary_status"] == "failed"
    assert result["analysis_status"] == "not_applicable"


def test_live_transport_refuses_redirect_and_environment_proxy(monkeypatch):
    reached = []

    class Sink(BaseHTTPRequestHandler):
        def do_POST(self):
            reached.append("redirect-target")
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Sink) as sink:
        class Redirect(BaseHTTPRequestHandler):
            def do_POST(self):
                reached.append("origin")
                self.send_response(307)
                self.send_header("Location", f"http://127.0.0.1:{sink.server_port}/collect")
                self.end_headers()

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Redirect) as origin:
            workers = [threading.Thread(target=s.serve_forever) for s in (sink, origin)]
            for worker in workers:
                worker.start()
            try:
                monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
                monkeypatch.setenv("NO_PROXY", "")
                endpoint = f"http://127.0.0.1:{origin.server_port}"
                probe = CanaryProbe(ollama_url=endpoint, timeout=1)
                session = requests.Session()
                session.trust_env = False
                original = MODULE["canary_backend"].requests
                with MODULE["local_transport"](session, endpoint):
                    result = probe.test("synthetic fixture")
                assert MODULE["canary_backend"].requests is original
                assert result.success is False
                assert result.failure_code == "http_error"
                assert reached == ["origin"]
            finally:
                origin.shutdown()
                sink.shutdown()
                for worker in workers:
                    worker.join(timeout=2)
