"""Configured method shadows and truthful structural-failure receipts."""
import pytest

from little_canary.admission import _structural_hold, prepare_scanner, screen_for_admission
from little_canary.analyzer import BehavioralAnalyzer
from little_canary.canary import CanaryProbe
from little_canary.pipeline import SecurityPipeline
from little_canary.structural_filter import StructuralFilter

from .test_admission_owned import http as http
from .test_admission_owned import native

COMPONENTS = ((None, SecurityPipeline), ("canary_probe", CanaryProbe),
              ("structural_filter", StructuralFilter), ("analyzer", BehavioralAnalyzer))
METHODS = [(component, name) for component, cls in COMPONENTS for name in dir(cls)
           if not name.startswith("__") and callable(getattr(cls, name, None))]


@pytest.mark.parametrize("component_name,method_name", METHODS)
def test_all_configured_native_method_shadows_reject_before_execution(http, component_name, method_name):
    calls, _ = http
    pipeline = native()
    component = pipeline if component_name is None else getattr(pipeline, component_name)
    def never(*args, **kwargs):
        pytest.fail("Configured native method shadow executed")
    setattr(component, method_name, never)
    decision = prepare_scanner(pipeline).screen("Summarize this exact whole report.")
    assert not decision.admitted and decision.checker_status == "rejected"
    assert decision.checker_provenance == "unsupported_native"
    assert decision.canary_status == decision.structural_status == decision.analysis_status == "not_attempted"
    assert calls == []


def test_custom_pattern_data_remains_owned_and_supported(http):
    calls, _ = http
    pipeline = native()
    pipeline.canary_probe.num_ctx = None
    pipeline.structural_filter = StructuralFilter(custom_patterns=[("privatepolicyword", "custom rule")])
    scanner = prepare_scanner(pipeline)
    pipeline.structural_filter = StructuralFilter()
    decision = scanner.screen("privatepolicyword report")
    assert decision.state == "block" and decision.structural_status == "blocked"
    assert decision.checker_provenance == "native_owned" and decision.checker_status == "partial"
    assert calls == []


def test_public_structural_failure_does_not_claim_unattempted_inspection(http):
    calls, _ = http
    pipeline = native()
    pipeline.structural_filter.max_input_length = None
    decision = screen_for_admission(pipeline, "Summarize this exact whole report.")
    assert not decision.admitted and decision.degraded and decision.checker_status == "error"
    assert decision.structural_status == "unknown"
    assert decision.canary_status == decision.analysis_status == "not_attempted"
    assert decision.risk_score is None and calls == []


@pytest.mark.parametrize("preflight,observation", [(None, "not_observed"),
    (False, "preflight_unavailable"), (False, "preflight_rejected")])
def test_structural_failure_retains_existing_preflight_facts(http, preflight, observation):
    calls, _ = http
    pipeline = native()
    pipeline.structural_filter.max_input_length = None
    decision = _structural_hold(pipeline, "Summarize this exact whole report.",
                                "Static preflight reason.", preflight=preflight, observation=observation)
    assert decision.checker_status == "error" and decision.structural_status == "unknown"
    assert decision.context_preflight_passed is preflight and decision.backend_observation == observation
    assert decision.canary_status == decision.analysis_status == "not_attempted"
    assert not decision.admitted and decision.risk_score is None and calls == []
