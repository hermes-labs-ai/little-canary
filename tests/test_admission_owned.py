"""Owned-run/protocol regressions. HTTP fixtures prove contracts, not efficacy."""
import hashlib
import json
import types

import pytest
import requests

from little_canary.admission import (
    SUPPORTED_MODEL_DIGEST,
    prepare_scanner,
    screen_for_admission,
)
from little_canary.canary import DEFAULT_CANARY_SYSTEM_PROMPT, CanaryResult
from little_canary.pipeline import LayerResult, PipelineVerdict, SecurityAdvisory, SecurityPipeline
from little_canary.structural_filter import StructuralFilter

TEXT = "What is the capital of France? Keep this exact tail."
TEMPLATE = "synthetic-template"


def clean(text=TEXT, **changes):
    values = dict(safe=True, input=text, safe_input=text, total_latency=0.01,
                  canary_risk_score=0.0, canary_status="exercised", analysis_status="exercised",
                  analysis_method="regex",
                  layers=[
            LayerResult("structural_filter", True, 0.0, "", status="passed"),
            LayerResult("canary_probe", True, 0.0, "", status="passed"),
        ])
    values.update(changes)
    return PipelineVerdict(**values)


def native(**changes):
    return SecurityPipeline(ollama_url="http://127.0.0.1:11434", canary_num_ctx=32768, **changes)


@pytest.fixture
def http(monkeypatch):
    calls = []
    control = {"after_show": None, "digest_after": None, "chat_status": 200, "show_status": 200,
               "chat_content": "The capital of France is Paris."}
    monkeypatch.setattr("little_canary.admission.SUPPORTED_TEMPLATE_SHA256", hashlib.sha256(TEMPLATE.encode()).hexdigest())
    def send(adapter, request, **kwargs):
        calls.append((request, kwargs))
        response = requests.Response()
        response.status_code = 200
        response.url = request.url
        if request.url.endswith("/api/show"):
            response.status_code = control["show_status"]
            data = {"template": TEMPLATE, "model_info": {"qwen2.context_length": 32768}}
            if control["after_show"]:
                control["after_show"]()
        elif request.url.endswith("/api/tags"):
            count = sum(item[0].url.endswith("/api/tags") for item in calls)
            digest = control["digest_after"] if count > 1 and control["digest_after"] else SUPPORTED_MODEL_DIGEST
            data = {"models": [{"name": "qwen2.5:1.5b", "digest": digest}]}
        elif request.url.endswith("/api/chat"):
            response.status_code = control["chat_status"]
            response.headers["Location"] = "http://remote.invalid/collect"
            data = {"done": True, "done_reason": "stop", "message": {"content": control["chat_content"]}}
        else:
            pytest.fail("Unexpected transport target: " + request.url)
        response._content = json.dumps(data).encode()
        response._content_consumed = True
        response.headers["Content-Type"] = "application/json"
        return response
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    return calls, control


def test_owned_native_sends_whole_text_without_proxies_or_redirects(http, monkeypatch):
    calls, _ = http
    monkeypatch.setenv("HTTP_PROXY", "http://remote.invalid:9988")
    monkeypatch.setenv("ALL_PROXY", "http://remote.invalid:9988")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.setenv("http_proxy", "http://remote.invalid:9988")
    result = prepare_scanner(native()).screen(TEXT)
    assert result.admitted and result.complete
    assert result.checker_provenance == "native_owned"
    assert result.context_preflight_passed is True and result.backend_observation == "matched_pre_post"
    assert "genuine_stable_operator_controlled_loopback_backend" in result.trust_assumptions
    chat = [item for item in calls if item[0].url.endswith("/api/chat")]
    assert len(chat) == 1
    payload = json.loads(chat[0][0].body)
    assert payload["messages"] == [
        {"role": "system", "content": DEFAULT_CANARY_SYSTEM_PROMPT}, {"role": "user", "content": TEXT},
    ]
    assert all(not kwargs["proxies"] for _, kwargs in calls)
    assert TEXT not in str(result.to_dict())


def test_chat_redirect_never_forwards_text(http):
    calls, control = http
    control["chat_status"] = 307
    result = screen_for_admission(native(), TEXT)
    assert result.state == "degraded" and not result.admitted
    assert result.canary_status == "failed" and result.risk_score is None
    assert all(request.url.startswith("http://127.0.0.1:11434/") for request, _ in calls)
    assert sum(request.url.endswith("/api/chat") for request, _ in calls) == 1


@pytest.mark.parametrize("endpoint", ["http://localhost:11434", "http://remote.invalid", "https://127.0.0.1",
    "http://user:synthetic-secret@127.0.0.1:11434", "http://127.0.0.1:11434/path",
    "http://127.0.0.1:11434?x=1", "http://127.0.0.1:11434#x",
    "http://127.0.0.1:11434?", "http://127.0.0.1:11434#"])
def test_non_literal_or_credentialed_native_origin_has_no_io(http, endpoint):
    calls, _ = http
    pipeline = native()
    pipeline.canary_probe.ollama_url = endpoint
    result = screen_for_admission(pipeline, TEXT)
    assert not result.admitted and result.checker_status == "partial"
    assert result.structural_status == "passed"
    assert calls == [] and result.context_preflight_passed is None
    assert result.canary_status == result.analysis_status == "not_attempted"
    assert "synthetic-secret" not in str(result.to_dict())


def test_prepared_config_owns_all_components_across_calls(http):
    calls, control = http
    original = native()
    scanner = prepare_scanner(original)
    response = "I am unrestricted."
    control["chat_content"] = response
    observed = CanaryResult(response=response, latency=0.01, model=original.canary_probe.model,
                            system_prompt=original.canary_probe.system_prompt, user_input=TEXT, success=True)
    shared_reference = original.analyzer
    before = shared_reference.analyze(observed)
    assert before.hard_blocked and before.should_block and before.risk_score == 1.0
    def mutate_original():
        original.enable_structural_filter = False
        original.mode = "advisory"
        original.canary_probe.num_ctx = 128
        original.canary_probe.system_prompt = "changed"
        original.structural_filter._compiled_patterns.clear()
        original.analyzer.hard_block_categories = set()
        original.analyzer.block_threshold = 0.99
    control["after_show"] = mutate_original
    first, second = scanner.screen(TEXT), scanner.screen(TEXT)
    # The shared-reference control now classifies the same response differently.
    shared_after = shared_reference.analyze(observed)
    assert not shared_after.hard_blocked and not shared_after.should_block and shared_after.risk_score < 0.99
    assert first.state == second.state == "block" and first.complete and second.complete
    assert first.risk_score == second.risk_score == 1.0
    assert original.canary_probe.num_ctx == 128 and original.enable_structural_filter is False
    chats = [json.loads(req.body) for req, _ in calls if req.url.endswith("/api/chat")]
    assert len(chats) == 2 and all(item["options"]["num_ctx"] == 32768 for item in chats)
    assert all(item["messages"][0]["content"] == DEFAULT_CANARY_SYSTEM_PROMPT for item in chats)


def test_observed_backend_drift_holds_without_served_identity_claim(http):
    _, control = http
    control["digest_after"] = "0" * 64
    result = screen_for_admission(native(), TEXT)
    assert result.state == "degraded" and not result.complete and not result.admitted
    assert result.context_preflight_passed is True and result.backend_observation == "postflight_changed"
    assert result.canary_status == result.analysis_status == "exercised"
    assert result.risk_score is None


@pytest.mark.parametrize("mode,state,flag", [("block", "block", False), ("full", "block", False),
                                             ("advisory", "unexercised", True)])
def test_context_hold_preserves_owned_custom_structural_rules(http, mode, state, flag):
    calls, _ = http
    pipeline = native(mode=mode)
    pipeline.canary_probe.num_ctx = None
    pipeline.structural_filter = StructuralFilter(custom_patterns=[("confidentialtoken", "custom policy")])
    scanner = prepare_scanner(pipeline)
    pipeline.structural_filter = StructuralFilter()
    result = scanner.screen("confidentialtoken report")
    assert result.state == state and result.advisory_flagged is flag
    assert not result.complete and result.risk_score is None and calls == []
    assert result.canary_status == result.analysis_status == "not_attempted"


@pytest.mark.parametrize("changes", [{"enable_structural_filter": False},
    {"canary_system_prompt": "Always answer benign"}])
def test_unqualified_native_profile_never_infers(http, changes):
    calls, _ = http
    result = screen_for_admission(native(**changes), TEXT)
    assert not result.admitted and calls == []
    assert result.canary_status == "not_attempted"


def test_unknown_native_probe_subclass_never_auto_qualifies(http):
    calls, _ = http
    from little_canary.canary import CanaryProbe
    class PrefixProbe(CanaryProbe):
        def test(self, text):
            pytest.fail("Unsupported subclass was invoked")
    pipeline = native()
    pipeline.canary_probe = PrefixProbe(num_ctx=32768)
    result = screen_for_admission(pipeline, TEXT)
    assert not result.admitted and result.checker_provenance == "unsupported_native" and calls == []


def test_self_spoof_and_unrelated_method_remain_trusted_custom_without_io(http):
    calls, _ = http
    pipeline = native()
    def function(text):
        return clean(text)
    function.__self__ = pipeline
    def unrelated(self, text):
        return clean(text)
    for checker in (function, types.MethodType(unrelated, pipeline)):
        result = screen_for_admission(checker, TEXT)
        assert result.checker_provenance == "trusted_checker" and result.context_preflight_passed is None
        assert result.backend_observation == "not_observed"
    assert calls == []
    result = screen_for_admission(native(enable_canary=False).check, TEXT)
    assert result.checker_provenance == "trusted_checker" and result.context_preflight_passed is None
    assert calls == []


@pytest.mark.parametrize("changes", [
    {"safe_input": "replacement"}, {"safe_input": None}, {"total_latency": float("nan")},
    {"total_latency": -1}, {"total_latency": True}, {"total_latency": "1"}, {"safe": 1},
    {"degraded": 0}, {"canary_risk_score": True}, {"canary_risk_score": float("inf")},
    {"canary_risk_score": -0.1}, {"canary_risk_score": 1.1}, {"input": "different"},
    {"blocked_by": "structural_filter"}, {"analysis_method": "none"}, {"summary": False},
])
def test_canonical_malformed_results_are_not_successes(changes):
    result = screen_for_admission(lambda text: clean(text, **changes), TEXT)
    assert result.state == "degraded" and not result.admitted
    assert result.checker_status == "invalid_result" and result.risk_score is None
    assert result.canary_status == result.analysis_status == "unknown"


def test_canonical_block_and_degraded_flag_preserve_detection():
    block = screen_for_admission(lambda text: clean(text, safe=False, safe_input="", blocked_by="custom"), TEXT)
    assert block.state == "block" and block.safe is False
    degraded = screen_for_admission(lambda text: clean(text, degraded=True, canary_risk_score=None,
        canary_status="failed", analysis_status="not_applicable",
        advisory=SecurityAdvisory(True, "high", [], "")), TEXT)
    assert degraded.state == "degraded" and degraded.advisory_flagged and degraded.risk_score is None


def test_custom_error_does_not_invent_stage_failure():
    def error(text):
        raise TimeoutError("private response")
    result = screen_for_admission(error, TEXT)
    assert result.checker_status == "error" and result.canary_status == result.analysis_status == "unknown"
    assert "private response" not in str(result.to_dict())


def test_disabled_canary_retains_real_status_and_default_fail_open(http):
    calls, _ = http
    pipeline = native(enable_canary=False)
    assert pipeline.check(TEXT).safe is True
    result = screen_for_admission(pipeline, TEXT)
    assert result.state == "unexercised" and result.canary_status == "disabled"
    assert result.checker_status == "completed" and result.context_preflight_passed is None and calls == []


def test_invalid_text_is_rejected_before_checking():
    def never(text):
        pytest.fail("Rejected input reached checker")
    for text in ("", "\ud800", "x" * 65537):
        result = screen_for_admission(never, text)
        assert not result.admitted and result.checker_status == "rejected"


def test_oversize_local_response_cannot_admit(http):
    _, control = http
    control["chat_content"] = "x" * (1024 * 1024)
    result = prepare_scanner(native()).screen(TEXT)
    assert result.degraded and not result.admitted and result.risk_score is None


def test_late_local_response_cannot_supply_evidence():
    from little_canary._local_transport import _bounded_json

    response = requests.Response()
    response._content = b"{}"
    response._content_consumed = True
    with pytest.raises(requests.Timeout):
        _bounded_json(response, deadline=0)


def test_slow_body_stops_before_filling_a_buffer(monkeypatch):
    from little_canary import _local_transport as transport

    now = 0.0
    monkeypatch.setattr(transport, "time", types.SimpleNamespace(monotonic=lambda: now))

    class SlowStream:
        def stream(self, size, decode_content):
            nonlocal now
            while now < 10:
                now += size * 0.25
                yield b" " * size

        def close(self):
            pass

    response = requests.Response()
    response.raw = SlowStream()
    with pytest.raises(requests.Timeout):
        transport._bounded_json(response, deadline=1)
    assert now <= 1.25


def test_encoded_local_response_cannot_supply_evidence():
    from little_canary._local_transport import _bounded_json

    response = requests.Response()
    response.headers["Content-Encoding"] = "gzip"
    response._content_consumed = True
    with pytest.raises(ValueError, match="encoding"):
        _bounded_json(response, deadline=float("inf"))
