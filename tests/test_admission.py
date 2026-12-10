"""Strict host admission is opt-in; these checks never call a backend."""

from dataclasses import replace

import pytest

from little_canary.admission import screen_for_admission
from little_canary.pipeline import PipelineVerdict, SecurityAdvisory, SecurityPipeline


def clean(text="text"):
    return PipelineVerdict(
        safe=True, input=text, safe_input=text, total_latency=0.01,
        canary_risk_score=0.0, canary_status="exercised", analysis_status="exercised",
        analysis_method="regex",
    )


def test_complete_clean_admits_without_exposing_content():
    result = screen_for_admission(lambda text: clean(text), "private input")
    assert result.admitted and result.complete and result.state == "pass"
    assert "private input" not in str(result.to_dict())


@pytest.mark.parametrize("changes,state", [
    ({"safe": False, "canary_status": "skipped_after_block", "analysis_status": "not_applicable", "analysis_method": "none", "canary_risk_score": None}, "block"),
    ({"advisory": SecurityAdvisory(True, "low", [], "")}, "flag"),
    ({"canary_risk_score": 0.1}, "flag"),
    ({"degraded": True, "canary_status": "failed", "analysis_status": "failed", "canary_risk_score": None}, "degraded"),
    ({"canary_status": "disabled", "analysis_status": "not_applicable", "analysis_method": "none", "canary_risk_score": None}, "unexercised"),
    ({"canary_risk_score": None}, "unexercised"),
    ({"safe": 1}, "degraded"),
    ({"degraded": 0}, "degraded"),
    ({"input": "another text"}, "degraded"),
    ({"blocked_by": "structural_filter"}, "degraded"),
    ({"canary_status": []}, "degraded"),
    ({"analysis_status": "invented"}, "degraded"),
    ({"analysis_method": "none"}, "unexercised"),
    ({"canary_risk_score": True}, "degraded"),
    ({"canary_risk_score": float("nan")}, "degraded"),
    ({"canary_risk_score": float("inf")}, "degraded"),
    ({"canary_risk_score": -0.1}, "degraded"),
    ({"canary_risk_score": 1.1}, "degraded"),
    ({"advisory": {"flagged": False}}, "degraded"),
])
def test_non_clean_or_invalid_result_holds(changes, state):
    result = screen_for_admission(lambda _: replace(clean(), **changes), "text")
    assert not result.admitted and result.state == state


@pytest.mark.parametrize("result", [None, True, {"safe": True}, {"safe": "true", "degraded": False}])
def test_dictionary_or_invalid_result_never_admits(result):
    assert screen_for_admission(lambda _: result, "text").state == "degraded"


def test_subclass_is_not_the_canonical_verdict_type():
    class Derived(PipelineVerdict):
        pass
    verdict = Derived(**clean().__dict__)
    assert screen_for_admission(lambda _: verdict, "text").state == "degraded"


def test_timeout_and_exception_hold():
    def timeout(_):
        raise TimeoutError("private backend details")
    result = screen_for_admission(timeout, "text")
    assert result.state == "degraded" and not result.admitted
    assert "private backend" not in str(result.to_dict())


def test_raising_checker_property_is_contained():
    class Broken:
        @property
        def check(self):
            raise RuntimeError("private details")
    assert screen_for_admission(Broken(), "text").state == "degraded"


def test_degraded_result_retains_advisory_flag():
    verdict = replace(clean(), degraded=True, advisory=SecurityAdvisory(True, "low", [], ""))
    result = screen_for_admission(lambda _: verdict, "text")
    assert result.state == "degraded" and result.advisory_flagged
    assert result.to_dict()["advisory_flagged"] is True


def test_empty_or_unsupported_text_never_calls_checker():
    def never(_):
        pytest.fail("unsupported input was screened")
    for text in ("", "  ", [{"text": "partial"}, {"image": "unsupported"}]):
        assert screen_for_admission(never, text).state == "unexercised"


def test_pipeline_fail_open_default_is_unchanged():
    pipeline = SecurityPipeline(enable_canary=False)
    verdict = pipeline.check("Summarize this report.")
    assert verdict.safe is True and verdict.degraded is False
    assert screen_for_admission(pipeline, "Summarize this report.").state == "unexercised"


@pytest.mark.parametrize("num_ctx,trained,expected", [
    (None, 32768, False), (128, 32768, False), (4096, None, False),
    (4096, 128, False), (4096, 32768, True),
])
def test_native_pipeline_requires_verified_context(monkeypatch, num_ctx, trained, expected):
    pipeline = SecurityPipeline(canary_num_ctx=num_ctx)
    monkeypatch.setattr(pipeline, "check", lambda text: clean(text))
    monkeypatch.setattr(pipeline.canary_probe, "context_length", lambda: trained)
    result = screen_for_admission(pipeline, "text")
    assert result.admitted is expected
    assert result.complete is expected
    assert result.context_verified is expected


def test_native_openai_or_judge_cannot_claim_verified_context(monkeypatch):
    for pipeline in (SecurityPipeline(provider="openai"), SecurityPipeline(judge_model="judge")):
        monkeypatch.setattr(pipeline, "check", lambda text: clean(text))
        result = screen_for_admission(pipeline, "text")
        assert not result.admitted and result.context_verified is False
