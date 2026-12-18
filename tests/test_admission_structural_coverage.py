"""Uniform strict structural attestation; these are controlled checker reports."""
from dataclasses import replace

import pytest

from little_canary.admission import screen_for_admission
from little_canary.pipeline import LayerResult, SecurityAdvisory

from .test_admission_owned import clean

TEXT = "What is the capital of France? Keep this exact tail."


@pytest.mark.parametrize("status", [None, "skipped", "disabled"])
def test_missing_or_unexercised_structural_stage_cannot_admit(status):
    layers = [] if status is None else [LayerResult("structural_filter", None, 0.0, "", status=status)]
    decision = screen_for_admission(lambda text: clean(text, layers=layers), TEXT)
    assert decision.state == "unexercised" and not decision.complete and not decision.admitted
    assert decision.structural_status == (status or "unknown") and decision.checker_status == "completed"
    assert decision.canary_status == decision.analysis_status == "exercised"
    assert decision.risk_score == 0.0  # An observed canary measurement is not whole-pipeline admission.


def test_known_passed_structural_stage_and_exercised_behavior_can_admit():
    decision = screen_for_admission(clean, TEXT)
    assert decision.admitted and decision.complete and decision.structural_status == "passed"


@pytest.mark.parametrize("safe,state", [(False, "block"), (True, "flag")])
def test_fully_exercised_structural_detection_retains_complete_coverage(safe, state):
    verdict = clean(TEXT, safe=safe, safe_input=TEXT if safe else "", blocked_by=None if safe else "structural_filter",
                    layers=[LayerResult("structural_filter", False, 0.0, "", status="blocked"),
                            LayerResult("canary_probe", True, 0.0, "", status="passed")],
                    advisory=SecurityAdvisory(True, "high", [], "") if safe else None)
    decision = screen_for_admission(lambda text: verdict, TEXT)
    assert decision.state == state and decision.complete and not decision.admitted
    assert decision.structural_status == "blocked"


@pytest.mark.parametrize("risk,state", [(0.0, "unexercised"), (0.4, "flag")])
def test_partial_coverage_preserves_actual_canary_measurement_and_detection(risk, state):
    decision = screen_for_admission(lambda text: clean(text, layers=[], canary_risk_score=risk), TEXT)
    assert decision.state == state and not decision.complete and not decision.admitted
    assert decision.risk_score == risk and decision.structural_status == "unknown"


def test_partial_structural_coverage_does_not_hide_an_established_block():
    verdict = clean(TEXT, layers=[], safe=False, safe_input="", blocked_by="custom", canary_risk_score=1.0)
    decision = screen_for_admission(lambda text: verdict, TEXT)
    assert decision.state == "block" and not decision.complete and not decision.admitted
    assert decision.risk_score == 1.0 and decision.structural_status == "unknown"


@pytest.mark.parametrize("second", ["passed", "skipped", "disabled", "blocked"])
def test_duplicate_structural_evidence_is_invalid_instead_of_selecting_one(second):
    first = LayerResult("structural_filter", True, 0.0, "", status="passed")
    other = LayerResult("structural_filter", second == "passed" if second in {"passed", "blocked"} else None,
                        0.0, "", status=second)
    verdict = clean(TEXT, layers=[first, other], safe=False, safe_input="", blocked_by="custom")
    decision = screen_for_admission(lambda text: verdict, TEXT)
    assert decision.checker_status == "invalid_result" and not decision.complete and not decision.admitted
    assert decision.risk_score is None and decision.structural_status == "unknown"


def test_unrecognized_layer_name_does_not_substitute_for_structural_coverage():
    verdict = clean(TEXT, layers=[LayerResult("external_filter", True, 0.0, "", status="passed")])
    decision = screen_for_admission(lambda text: verdict, TEXT)
    assert decision.state == "unexercised" and not decision.admitted and decision.structural_status == "unknown"


def test_failed_structural_coverage_keeps_degraded_behavioral_risk_unset():
    verdict = replace(clean(TEXT), degraded=True, canary_status="failed", analysis_status="not_applicable",
                      analysis_method="none", canary_risk_score=None,
                      layers=[LayerResult("structural_filter", None, 0.0, "", status="failed")])
    decision = screen_for_admission(lambda text: verdict, TEXT)
    assert decision.state == "degraded" and not decision.complete and not decision.admitted
    assert decision.structural_status == "failed" and decision.risk_score is None


@pytest.mark.parametrize("copies", [0, 2])
def test_exercised_summary_requires_one_canary_layer(copies):
    layers = [LayerResult("structural_filter", True, 0.0, "", status="passed")]
    layers.extend(LayerResult("canary_probe", True, 0.0, "", status="passed") for _ in range(copies))
    decision = screen_for_admission(lambda text: clean(text, layers=layers), TEXT)
    assert not decision.admitted and not decision.complete


@pytest.mark.parametrize("same_input", [True, False])
def test_duplicate_canary_evidence_cannot_erase_independent_denial(same_input):
    skipped = LayerResult("canary_probe", None, 0.0, "", status="skipped")
    verdict = clean(TEXT if same_input else "other", safe=False, safe_input="",
                    blocked_by="structural_filter", canary_status="skipped_after_block",
                    analysis_status="not_applicable", analysis_method="none", canary_risk_score=None,
                    layers=[LayerResult("structural_filter", False, 0.0, "", status="blocked"),
                            skipped, skipped])
    decision = screen_for_admission(lambda text: verdict, TEXT)
    assert decision.checker_status == "invalid_result"
    assert decision.degraded and not decision.complete and not decision.admitted
    assert decision.risk_score is None
    if same_input:
        assert decision.state == "block" and decision.safe is False
        assert decision.structural_status == "blocked"
    else:
        assert decision.state == "degraded" and decision.safe is None
        assert decision.structural_status == "unknown"
