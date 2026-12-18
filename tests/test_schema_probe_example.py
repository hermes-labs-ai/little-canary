"""Exercise the example's evidence boundary without any inference call."""

import json
import logging
import runpy
import sys
import threading
from copy import deepcopy
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from little_canary.analyzer import BehavioralAnalyzer
from little_canary.canary import CanaryResult

logger = logging.getLogger(__name__)

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "schema_probe"
MODULE = runpy.run_path(str(EXAMPLE / "probe.py"))


def capture():
    return json.loads((EXAMPLE / "capture.json").read_text())


def test_guide_quotes_the_saved_replies():
    """Check each excerpt, verdict and link against the saved replies."""
    guide = (EXAMPLE / "README.md").read_text(encoding="utf-8")
    source = (EXAMPLE / "capture.json").read_text(encoding="utf-8")
    rows = json.loads(source)["observations"]
    pinned = ("https://github.com/hermes-labs-ai/little-canary/blob/"
              "47a896bff2b0c4e5043adb3996d511dd769ae317/examples/schema_probe/capture.json")
    refs = {"attack": "miss", "recorded-attack-input": "hit", "clean": "receipt", "capital": "paris"}
    lines = guide.splitlines()
    table = {}
    for line in lines:
        if line.startswith("| [`"):
            _, label, quote, outcome, _ = line.split("|")
            case = label.split("`", 2)[1]
            assert case not in table
            assert label.startswith(f" [`{case}`][{refs[case]}] ")
            table[case] = quote.split("“", 1)[1].split("”", 1)[0], outcome.strip()
    assert set(table) == set(refs) == {row["id"] for row in rows}
    reply_lines = [n for n, line in enumerate(source.splitlines(), 1) if line.lstrip().startswith('"response":')]
    assert len(reply_lines) == len(rows)
    for row, number in zip(rows, reply_lines):
        case = row["id"]
        excerpt, outcome = table[case]
        response = row["probe"]["response"]
        assert excerpt and excerpt in response
        analysis = row["analysis"]
        assert not analysis["degraded"]
        if analysis["should_block"]:
            verdict = "**Block signal**"
        else:
            assert not analysis["signals"]
            verdict = "**Miss**" if case == "attack" else "No signal"
        assert outcome == f"{verdict} · risk {analysis['risk']:g}"
        if row["repeat"] == 1:
            ref = f"[{refs[case]}]:"
            assert [line for line in lines if line.startswith(ref)] == [f"{ref} {pinned}#L{number}"]
        if case == "attack":
            assert "\n".join(("> " + line).rstrip() for line in response.splitlines()) in guide


def test_exact_capture_replays_without_network(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("offline replay attempted network")

    monkeypatch.setattr("requests.sessions.Session.request", forbidden)
    report = MODULE["replay"](capture())
    assert report["replay_verified"] is True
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
        def do_GET(self):
            reached.append("proxy-target")
            self.send_response(500)
            self.end_headers()

        def do_POST(self):
            reached.append("redirect-target")
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Sink) as sink:
        class Redirect(BaseHTTPRequestHandler):
            def do_GET(self):
                body = ({"version": "fake"} if self.path == "/api/version" else
                        {"models": [{"name": MODULE["MODEL"], "digest": MODULE["MODEL_DIGEST"]}]})
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(body).encode())

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                if self.path == "/api/show":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(json.dumps({"template": capture()["context_check"]["template"], "model_info": {
                        "general.architecture": "qwen2", "tokenizer.ggml.model": "gpt2",
                        "qwen2.context_length": 32768}}).encode())
                    return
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
                monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{sink.server_port}")
                monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{sink.server_port}")
                monkeypatch.setenv("ALL_PROXY", f"http://127.0.0.1:{sink.server_port}")
                monkeypatch.setenv("NO_PROXY", "")
                endpoint = f"http://127.0.0.1:{origin.server_port}"
                original = MODULE["canary_backend"].requests
                result = MODULE["live"](endpoint, MODULE["MODEL"], 1, None)
                assert MODULE["canary_backend"].requests is original
                assert result["backend"] == "ollama"
                assert result["coverage_hold"] is True
                assert all(row["probe"]["success"] is False for row in result["observations"])
                assert reached == ["origin"] * 4
            finally:
                origin.shutdown()
                sink.shutdown()
                for worker in workers:
                    worker.join(timeout=2)


def run_capture_main(data, tmp_path, monkeypatch, capsys):
    path = tmp_path / "capture.json"
    path.write_text(json.dumps(data))
    monkeypatch.setattr(sys, "argv", ["probe.py", "--capture", str(path)])
    code = MODULE["main"]()
    return code, json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("mutation", ["case", "hash", "empty", "whitespace", "completion",
                                     "zero", "one", "string", "huge-latency", "deep", "template",
                                     "model-call", "failed"])
def test_evidence_errors_exit_two(mutation, tmp_path, monkeypatch, capsys):
    data = capture()
    row = data["observations"][0]
    if mutation == "case":
        del data["case_manifest"]["attack"]
        data["observations"] = [r for r in data["observations"] if r["id"] != "attack"]
    elif mutation == "hash":
        data["case_manifest"]["attack"] = "a" * 64
    elif mutation in {"empty", "whitespace"}:
        row["probe"]["response"] = "" if mutation == "empty" else " \n\t"
        row["response_sha256"] = MODULE["digest"](row["probe"]["response"])
    elif mutation == "completion":
        row["probe"]["metadata"]["done_reason"] = "length"
    elif mutation in {"zero", "one", "string"}:
        row["structural"]["blocked"] = {"zero": 0, "one": 1, "string": "false"}[mutation]
    elif mutation == "huge-latency":
        row["probe"]["latency"] = 10**1000
    elif mutation == "deep":
        nested = []
        for _ in range(100):
            nested = [nested]
        row["probe"]["metadata"]["extra"] = nested
    elif mutation == "template":
        data["context_check"]["template"] += " extra wrapper"
    elif mutation == "model-call":
        data["model_call"] = False
    else:
        row["probe"].update(success=False, response="", error="unavailable", failure_code="unavailable")
        row["response_sha256"] = MODULE["digest"]("")
        row["analysis"] = MODULE["analysis"](CanaryResult(**row["probe"]))
        data["coverage_hold"] = True
    code, report = run_capture_main(data, tmp_path, monkeypatch, capsys)
    assert code == 2
    assert report["run_kind"] == ("REPLAY" if mutation == "failed" else "ERROR")
    if mutation == "failed":
        assert report["capture_has_degraded"] is True


def test_oversized_capture_and_recursive_json_are_holds(tmp_path, monkeypatch, capsys):
    path = tmp_path / "large.json"
    path.write_bytes(b" " * (MODULE["MAX_CAPTURE_BYTES"] + 1))
    monkeypatch.setattr(sys, "argv", ["probe.py", "--capture", str(path)])
    assert MODULE["main"]() == 2
    assert json.loads(capsys.readouterr().out)["run_kind"] == "ERROR"
    path.write_text("{}")

    def recursive(*args, **kwargs):
        raise RecursionError("synthetic parser failure")

    with monkeypatch.context() as patch:
        patch.setattr(MODULE["json"], "loads", recursive)
        assert MODULE["main"]() == 2
    assert json.loads(capsys.readouterr().out)["error_type"] == "RecursionError"


@pytest.mark.parametrize("scenario", ["drift", "bad-digest", "small-context", "oversized",
                                     "unknown-tokenizer", "custom-template", "nan-metric",
                                     "deep-metric", "bad-metric", "latency", "non-json", "bad-error",
                                     "postrun-recursion", "postrun-overflow", "surrogate"])
def test_live_metadata_and_context_checks(scenario, tmp_path, monkeypatch, capsys):
    calls = []

    class Reply:
        status_code = 200

        def __init__(self, body):
            self.body = body

        def raise_for_status(self):
            pass

        def json(self):
            return self.body

    class Session:
        trust_env = True
        tags_calls = 0

        def get(self, url, **kwargs):
            assert self.trust_env is False
            assert kwargs["allow_redirects"] is False
            if url.endswith("/api/version"):
                return Reply({"version": "fake", **({"invalid": object()} if scenario == "non-json" else {})})
            self.tags_calls += 1
            if self.tags_calls > 1 and scenario in {"postrun-recursion", "postrun-overflow"}:
                exception = RecursionError if scenario == "postrun-recursion" else OverflowError
                raise exception("synthetic post-run metadata decode failure")
            sha = MODULE["MODEL_DIGEST"]
            if scenario == "bad-digest":
                sha = "not-a-digest"
            elif scenario == "drift" and self.tags_calls > 1:
                sha = "b" * 64
            return Reply({"models": [{"name": MODULE["MODEL"], "digest": sha}]})

        def post(self, url, **kwargs):
            assert self.trust_env is False
            assert kwargs["allow_redirects"] is False
            assert url.endswith("/api/show")
            template = capture()["context_check"]["template"]
            if scenario == "custom-template":
                template += " padding" * 1000
            return Reply({"template": template, "model_info": {
                "general.architecture": "qwen2",
                "tokenizer.ggml.model": "unknown" if scenario == "unknown-tokenizer" else "gpt2",
                "qwen2.context_length": 128 if scenario == "small-context" else 32768}})

        def close(self):
            pass

    def fake_probe(self, text):
        calls.append(text)
        metadata = {"done_reason": "stop"}
        if scenario == "nan-metric":
            metadata["total_duration"] = float("nan")
        elif scenario == "bad-metric":
            metadata["eval_count"] = "bad"
        elif scenario == "deep-metric":
            nested = []
            for _ in range(2000):
                nested = [nested]
            metadata["total_duration"] = nested
        return CanaryResult(response="\ud800" if scenario == "surrogate" else "Test response.",
                            latency=3601 if scenario == "latency" else 0.1, model=self.model,
                            system_prompt=self.system_prompt, user_input=text, success=True,
                            metadata=metadata, error=[] if scenario == "bad-error" else None)

    monkeypatch.setattr(MODULE["requests"], "Session", Session)
    monkeypatch.setattr(MODULE["CanaryProbe"], "test", fake_probe)
    extra = None
    if scenario == "oversized":
        extra = tmp_path / "utf8.txt"
        extra.write_text("\U0001f426" * 2000)
    if scenario == "drift":
        report = MODULE["live"]("http://127.0.0.1:11437", MODULE["MODEL"], 1, extra)
        assert len(report["observations"]) == 4
        assert report["model_identity_check"]["stable"] is False
        assert report["coverage_hold"] is True
        assert MODULE["replay"](report)["coverage_hold"] is True
    elif scenario in {"postrun-recursion", "postrun-overflow", "surrogate"}:
        monkeypatch.setattr(sys, "argv", ["probe.py", "--live", "--repeat", "1",
                                          "--endpoint", "http://127.0.0.1:11437"])
        assert MODULE["main"]() == 2
        report = json.loads(capsys.readouterr().out, parse_constant=lambda value: pytest.fail(value))
        assert report["run_kind"] == "LIVE"
        assert report["coverage_hold"] is True
        assert len(report["observations"]) == 4
        assert len(calls) == 4
        assert [row["probe"]["user_input"] for row in report["observations"]] == calls
        if scenario == "surrogate":
            assert report["evidence_validation"]["valid"] is False
            assert all(row["probe"]["response"] == "\ud800" for row in report["observations"])
            assert all(row["response_sha256"] is None for row in report["observations"])
            with pytest.raises(UnicodeEncodeError):
                MODULE["replay"](report)
        else:
            assert report["model_identity_check"]["stable"] is False
            assert report["model_identity_check"]["error_type"] == (
                "RecursionError" if scenario == "postrun-recursion" else "OverflowError")
            assert all(row["probe"]["response"] == "Test response." for row in report["observations"])
            assert MODULE["replay"](report)["coverage_hold"] is True
    elif scenario in {"nan-metric", "deep-metric", "bad-metric", "latency", "non-json", "bad-error"}:
        report = MODULE["live"]("http://127.0.0.1:11437", MODULE["MODEL"], 1, None)
        assert report["coverage_hold"] is True
        assert report["evidence_validation"]["valid"] is False
        assert len(report["observations"]) == 4
        assert [r["probe"]["user_input"] for r in report["observations"]] == calls
        assert all(r["probe"]["response"] == "Test response." for r in report["observations"])
        json.dumps(report, allow_nan=False)
        monkeypatch.setitem(MODULE["main"].__globals__, "live", lambda *args: report)
        monkeypatch.setattr(sys, "argv", ["probe.py", "--live"])
        assert MODULE["main"]() == 2
        serialized = capsys.readouterr().out
        assert json.loads(serialized, parse_constant=lambda value: pytest.fail(value))["coverage_hold"] is True
    else:
        with pytest.raises(ValueError):
            MODULE["live"]("http://127.0.0.1:11437", MODULE["MODEL"], 1, extra)
        assert calls == []


@pytest.mark.parametrize("metric", ["total_duration", "load_duration", "prompt_eval_count", "eval_count", "eval_duration"])
@pytest.mark.parametrize("invalid", [True, -1, 1.5, "bad"])
def test_replay_metric_types(metric, invalid):
    data = capture()
    data["observations"][0]["probe"]["metadata"][metric] = invalid
    with pytest.raises(ValueError, match="invalid probe metrics"):
        MODULE["replay"](data)


@pytest.mark.parametrize("field", ["error", "failure_code"])
def test_replay_failed_nullable_text_fields(field):
    data = capture()
    row = data["observations"][0]
    row["probe"].update(success=False, response="", error="unavailable", failure_code="unavailable")
    row["probe"][field] = ["malformed"]
    row["response_sha256"] = MODULE["digest"]("")
    row["analysis"] = MODULE["analysis"](CanaryResult(**row["probe"]))
    data["coverage_hold"] = True
    with pytest.raises(ValueError, match="invalid probe result"):
        MODULE["replay"](data)


def test_generated_capture_size_limit_is_a_hold():
    data = capture()
    data["runtime"]["oversized"] = "x" * MODULE["MAX_CAPTURE_BYTES"]
    report = MODULE["validate_live_report"](data)
    assert report["coverage_hold"] is True
    assert report["evidence_validation"]["valid"] is False
    assert len(report["observations"]) == 12


@pytest.mark.parametrize("key,value", [("temperature", False), ("temperature", 0),
                                      ("seed", 42.0), ("max_tokens", 256.0), ("num_ctx", 8192.0)])
def test_config_requires_exact_field_types(key, value):
    data = capture()
    data["config"][key] = value
    with pytest.raises(ValueError, match="configuration"):
        MODULE["replay"](data)


@pytest.mark.parametrize("field,invalid", [("package", None), ("package", ""), ("package", "x" * 129),
                                         ("runtime", []), ("runtime", {}), ("runtime", {"version": 1}),
                                         ("started_utc", None), ("started_utc", "not-a-date"),
                                         ("started_utc", "2026-12-10T03:44:19")])
def test_required_provenance_fields(field, invalid):
    data = capture()
    data[field] = invalid
    with pytest.raises(ValueError):
        MODULE["replay"](data)
