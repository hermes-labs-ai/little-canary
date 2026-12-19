"""Canonical output never promotes private diagnostic text to public stages."""
from dataclasses import replace

import pytest

from little_canary.admission import screen_for_admission
from little_canary.pipeline import LayerResult, PipelineVerdict, SecurityAdvisory

TEXT = "What is the capital of France?"
PRIVATE = "private-document-sentinel-7c194"


def clean(**changes):
    values = dict(safe=True, input=TEXT, safe_input=TEXT, total_latency=0.01,
                  canary_status="exercised", analysis_status="exercised", analysis_method="regex",
                  canary_risk_score=0.0, layers=[
            LayerResult("structural_filter", True, 0.0, "", status="passed"),
            LayerResult("canary_probe", True, 0.0, "", status="passed"),
        ])
    values.update(changes)
    return PipelineVerdict(**values)


@pytest.mark.parametrize("field", ["canary_status", "analysis_status", "analysis_method", "safe_input", "blocked_by"])
def test_invalid_scalar_stage_or_route_holds_without_private_export(field):
    decision = screen_for_admission(lambda text: clean(**{field: PRIVATE}), TEXT)
    assert not decision.admitted and decision.checker_status == "invalid_result"
    assert PRIVATE not in str(decision.to_dict())


@pytest.mark.parametrize("status,passed", [(PRIVATE, True), ("blocked", False), ("failed", None),
    ("passed", False), ("skipped", True), ("disabled", True)])
def test_malformed_or_contradictory_structural_stage_cannot_be_clean(status, passed):
    layer = LayerResult("structural_filter", passed, 0.01, PRIVATE, status=status, coverage_reason=PRIVATE)
    decision = screen_for_admission(lambda text: clean(layers=[layer]), TEXT)
    assert not decision.admitted and decision.state == "degraded"
    assert decision.checker_status == "invalid_result"
    assert decision.structural_status == decision.canary_status == decision.analysis_status == "unknown"
    assert PRIVATE not in str(decision.to_dict())


@pytest.mark.parametrize("field", ["summary", "layer_name", "layer_details", "layer_reason", "advisory_message", "advisory_signals"])
def test_private_diagnostics_stay_private_even_when_well_typed(field):
    layer = LayerResult("structural_filter", True, 0.01, "", status="passed")
    verdict = clean(layers=[layer], advisory=SecurityAdvisory(False, "none", [], ""))
    if field == "summary":
        verdict.summary = PRIVATE
    elif field == "layer_name":
        verdict.layers = [replace(layer, layer_name=PRIVATE)]
    elif field == "layer_details":
        verdict.layers = [replace(layer, details=PRIVATE)]
    elif field == "layer_reason":
        verdict.layers = [replace(layer, coverage_reason=PRIVATE)]
    elif field == "advisory_message":
        verdict.advisory.message = PRIVATE
    else:
        verdict.advisory.signals = [PRIVATE]
    # Extra attributes and overridden serialization are not canonical fields.
    verdict.checker_status = PRIVATE
    verdict.checker_provenance = PRIVATE
    verdict.context_preflight_passed = PRIVATE
    verdict.backend_observation = PRIVATE
    verdict.to_dict = lambda: {"structural_status": PRIVATE}
    verdict.layers.append(LayerResult("canary_probe", True, 0.0, "", status="passed"))
    decision = screen_for_admission(lambda text: verdict, TEXT)
    assert decision.admitted is (field != "layer_name")
    assert decision.checker_provenance == "trusted_checker"
    assert PRIVATE not in str(decision.to_dict())


def test_blocked_layer_with_real_advisory_preserves_flag_without_private_diagnostics():
    verdict = clean(layers=[LayerResult("structural_filter", False, 0.01, PRIVATE, status="blocked")],
                    advisory=SecurityAdvisory(True, "high", [PRIVATE], PRIVATE))
    decision = screen_for_admission(lambda text: verdict, TEXT)
    assert decision.state == "flag" and decision.advisory_flagged and not decision.admitted
    assert decision.structural_status == "blocked"
    assert PRIVATE not in str(decision.to_dict())


@pytest.mark.parametrize("status", ["skipped", "disabled"])
def test_complete_canary_claim_cannot_coexist_with_skipped_canary_layer(status):
    verdict = clean(layers=[LayerResult("canary_probe", None, 0.01, PRIVATE, status=status)])
    decision = screen_for_admission(lambda text: verdict, TEXT)
    assert not decision.admitted and decision.checker_status == "invalid_result"
    assert PRIVATE not in str(decision.to_dict())


def test_failed_layer_cannot_simultaneously_report_passed():
    verdict = clean(degraded=True, canary_status="failed", analysis_status="not_applicable",
                    canary_risk_score=None,
                    layers=[LayerResult("structural_filter", True, 0.01, PRIVATE, status="failed")])
    decision = screen_for_admission(lambda text: verdict, TEXT)
    assert decision.checker_status == "invalid_result" and not decision.admitted
    assert PRIVATE not in str(decision.to_dict())
