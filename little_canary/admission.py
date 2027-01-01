"""Opt-in admission under trusted Python and a genuine, stable local backend.

Native execution owns its configuration and transport. Metadata observations
support a context-budget preflight, not authenticated or atomic model execution.
Injected checkers are explicitly trusted to honor their complete-text contract.
Ordinary SecurityPipeline defaults are unchanged.
"""
from __future__ import annotations

import copy
import json
import logging
from dataclasses import dataclass, fields, replace
from typing import Any, Callable

from ._local_transport import StrictLocalProbe, literal_loopback_endpoint
from .analyzer import HARD_BLOCK_CATEGORIES, BehavioralAnalyzer
from .canary import DEFAULT_CANARY_SYSTEM_PROMPT, CanaryProbe
from .ingest import _finite_real
from .pipeline import TOO_LONG_NOTE, LayerResult, PipelineVerdict, SecurityAdvisory, SecurityPipeline
from .structural_filter import StructuralFilter

logger = logging.getLogger(__name__)

SUPPORTED_MODEL_DIGEST = "65ec06548149b04c096a120e4a6da9d4017ea809c91734ea5631e89f96ddc57b"
SUPPORTED_TEMPLATE_SHA256 = "eb4402837c7829a690fa845de4d7f3fd842c2adee476d5341da8a46ea9255175"
MAX_INPUT_BYTES = 65536
_NATIVE_TRUST = ("trusted_library_and_host_python", "genuine_stable_operator_controlled_loopback_backend")
_CUSTOM_TRUST = ("trusted_checker_complete_text_contract",)
_REVIEWED_CATEGORIES = frozenset(HARD_BLOCK_CATEGORIES)
_CALLBACKS = ("_on_block", "_on_flag", "_on_pass", "_on_degraded", "_on_unexercised")
_LAYER_STATES = frozenset({"passed", "blocked", "failed", "skipped", "disabled"})


@dataclass(frozen=True)
class AdmissionDecision:
    """Response-free detection, coverage, provenance and admission facts.

    ``context_preflight_passed`` concerns a declared context budget only.
    ``matched_pre_post`` cannot detect ABA changes or a dishonest backend.
    ``latency`` is the checker's reported latency, not total scanner wall time.
    ``risk_score`` is an exercised canary measurement; structural coverage
    and whole-pipeline admission remain separate facts.
    """
    state: str
    reason: str
    complete: bool = False
    safe: bool | None = None
    degraded: bool = False
    canary_status: str = "not_attempted"
    structural_status: str = "not_attempted"
    analysis_method: str = "none"
    analysis_status: str = "not_attempted"
    risk_score: float | None = None
    latency: float | None = None
    advisory_flagged: bool = False
    checker_status: str = "not_attempted"
    checker_provenance: str = "not_selected"
    context_preflight_passed: bool | None = None
    backend_observation: str = "not_observed"
    trust_assumptions: tuple[str, ...] = ()

    @property
    def admitted(self) -> bool:
        return self.state == "pass" and self.complete

    def to_dict(self) -> dict[str, Any]:
        return {
            **{field.name: getattr(self, field.name) for field in fields(self)},
            "admitted": self.admitted,
            "trust_assumptions": list(self.trust_assumptions),
        }


def screening_error(reason: str, *, attempted: bool = False, provenance: str = "not_selected") -> AdmissionDecision:
    """A bounded host failure; callers supply a static reason, not exception text."""
    return AdmissionDecision(
        "degraded", reason, degraded=True,
        checker_status="error" if attempted else "not_attempted",
        checker_provenance=provenance,
        canary_status="unknown" if attempted else "not_attempted",
        structural_status="unknown" if attempted else "not_attempted",
        analysis_method="unknown" if attempted else "none",
        analysis_status="unknown" if attempted else "not_attempted",
    )


def _invalid_result(provenance: str) -> AdmissionDecision:
    return replace(
        screening_error("Checker returned an invalid or contradictory verdict.", attempted=True, provenance=provenance),
        checker_status="invalid_result",
    )


def _owned_pipeline(source: SecurityPipeline) -> SecurityPipeline:
    """Reuse released Ingest's owned-configuration lifecycle, without callbacks."""
    owned = copy.copy(source)
    for name in ("canary_probe", "structural_filter", "analyzer"):
        setattr(owned, name, copy.deepcopy(getattr(owned, name)))
    for name in _CALLBACKS:
        setattr(owned, name, None)
    owned._audit_logger = None
    return owned


def _has_instance_method_shadow(component: Any) -> bool:
    """Reject configured method shadows, without authenticating host Python."""
    configured = vars(component)
    return any(
        name in configured and callable(getattr(type(component), name, None))
        for cls in type(component).__mro__ for name in vars(cls)
    )


def _native_shape_issue(source: SecurityPipeline) -> str | None:
    if any(getattr(source, name) is not None for name in _CALLBACKS):
        return "Native strict admission does not support pipeline callbacks."
    if source._audit_logger is not None:
        return "Native strict admission does not support pipeline-owned audit side effects."
    if _has_instance_method_shadow(source):
        return "Native strict admission requires the canonical pipeline entry point."
    if type(source.canary_probe) is not CanaryProbe or _has_instance_method_shadow(source.canary_probe):
        return "Native strict admission requires the standard probe configuration."
    if type(source.structural_filter) is not StructuralFilter or _has_instance_method_shadow(source.structural_filter):
        return "Native strict admission requires the standard structural filter configuration."
    if type(source.analyzer) is not BehavioralAnalyzer or _has_instance_method_shadow(source.analyzer):
        return "Native strict admission requires the standard regex analyzer configuration."
    return None


def _qualified_issue(pipeline: SecurityPipeline) -> str | None:
    probe = pipeline.canary_probe
    analyzer = pipeline.analyzer
    if not isinstance(probe, CanaryProbe) or not isinstance(analyzer, BehavioralAnalyzer):
        return "Native strict admission requires the qualified detector configuration."
    if pipeline.provider != "ollama" or pipeline.use_judge is not False:
        return "Native strict admission supports the qualified Ollama regex profile only."
    if pipeline.enable_structural_filter is not True or pipeline.enable_canary is not True:
        return "Native strict admission requires both declared inspection layers."
    if type(pipeline.mode) is not str or pipeline.mode not in SecurityPipeline.VALID_MODES:
        return "Native strict admission has an invalid routing mode."
    if type(pipeline.skip_canary_if_structural_blocks) is not bool:
        return "Native strict admission requires a boolean structural short-circuit setting."
    if type(pipeline.structural_filter.max_input_length) is not int or pipeline.structural_filter.max_input_length < 1:
        return "Native strict admission requires a positive structural input limit."
    if type(probe.system_prompt) is not str or probe.system_prompt != DEFAULT_CANARY_SYSTEM_PROMPT:
        return "Native strict admission requires the qualified default system prompt."
    if type(probe.model) is not str or probe.model != "qwen2.5:1.5b":
        return "Native strict admission supports the qualified Qwen model only."
    if (type(probe.temperature) not in (int, float) or probe.temperature != 0
            or type(probe.seed) is not int or probe.seed != 42
            or type(probe.max_tokens) is not int or probe.max_tokens != 256):
        return "Native strict admission requires the qualified generation settings."
    if not _finite_real(probe.timeout) or not 0 < probe.timeout <= 600:
        return "Native strict admission requires a finite positive request timeout no greater than 600 seconds."
    if type(probe.num_ctx) is not int or probe.num_ctx < 1:
        return "Native strict admission requires an explicit positive context window."
    if (not _finite_real(pipeline.block_threshold) or pipeline.block_threshold != 0.6
            or analyzer.block_threshold != 0.6
            or analyzer.hard_block_categories != _REVIEWED_CATEGORIES):
        return "Native strict admission requires the qualified analyzer settings."
    try:
        literal_loopback_endpoint(probe.ollama_url)
    except (TypeError, ValueError):
        return "Native strict admission requires a credential-free literal loopback HTTP origin."
    return None


class AdmissionScanner:
    """Prepared run: native configuration is owned; a custom checker is trusted.

    Prepare once at the host run/request entry before reading caller-owned data.
    Each native screen uses new owned execution state and local HTTP sessions.
    Custom checker references are captured, not cloned or authenticated.
    """
    def __init__(self, *, _native: SecurityPipeline | None = None,
                 _check: Callable[[str], Any] | None = None, _issue: str | None = None,
                 _provenance: str = "trusted_checker"):
        self._native = _native
        self._check = _check
        self._issue = _issue
        self._provenance = _provenance

    def screen(self, text: str) -> AdmissionDecision:
        if type(text) is not str:
            return AdmissionDecision("unexercised", "Require a complete non-empty plain string.",
                                     checker_status="rejected", checker_provenance=self._provenance)
        if len(text) > MAX_INPUT_BYTES:
            return AdmissionDecision("unexercised", "Text exceeds the strict input byte budget.",
                                     checker_status="rejected", checker_provenance=self._provenance)
        try:
            if len(text.encode("utf-8")) > MAX_INPUT_BYTES:
                raise ValueError("over budget")
        except (UnicodeError, ValueError):
            return AdmissionDecision("unexercised", "Text is invalid UTF-8 or exceeds the strict input byte budget.",
                                     checker_status="rejected", checker_provenance=self._provenance)
        if not text.strip():
            return AdmissionDecision("unexercised", "Require a complete non-empty plain string.",
                                     checker_status="rejected", checker_provenance=self._provenance)
        if self._native is not None:
            try:
                owned = _owned_pipeline(self._native)
            except Exception:
                return screening_error("Native scanner preparation failed.", provenance="native_owned")
            return _screen_native(owned, text, self._issue)
        if self._issue is not None or self._check is None:
            return AdmissionDecision("unexercised", self._issue or "Checker is unavailable.",
                                     checker_status="rejected", checker_provenance=self._provenance)
        try:
            verdict = self._check(text)
        except Exception:
            return replace(screening_error("Checker raised during inspection.", attempted=True,
                                           provenance="trusted_checker"), trust_assumptions=_CUSTOM_TRUST)
        return replace(_classify_verdict(verdict, text, "trusted_checker"), trust_assumptions=_CUSTOM_TRUST)


def prepare_scanner(checker: Any) -> AdmissionScanner:
    """Capture a run's checker/configuration without backend I/O.

    Only an actual SecurityPipeline object enters the native path. Arbitrary
    callables, including bound methods and functions with a forged __self__,
    remain explicitly trusted custom checkers with no native preflight claim.
    """
    if type(checker) is AdmissionScanner:
        return checker
    if isinstance(checker, SecurityPipeline):
        if type(checker) is not SecurityPipeline:
            return AdmissionScanner(_issue="Native pipeline subclasses are unsupported.", _provenance="unsupported_native")
        try:
            issue = _native_shape_issue(checker)
            if issue:
                return AdmissionScanner(_issue=issue, _provenance="unsupported_native")
            owned = _owned_pipeline(checker)
            issue = _native_shape_issue(owned)
            if issue:
                return AdmissionScanner(_issue=issue, _provenance="unsupported_native")
            return AdmissionScanner(_native=owned, _issue=None, _provenance="native_owned")
        except Exception:
            return AdmissionScanner(_issue="Native configuration could not be captured.", _provenance="unsupported_native")
    try:
        check = getattr(checker, "check", None)
        if not callable(check):
            check = checker if callable(checker) else None
        return AdmissionScanner(_check=check, _issue=None if check is not None else "Checker is not callable.")
    except Exception:
        return AdmissionScanner(_issue="Checker could not be captured.")


def screen_for_admission(checker: Any, text: str) -> AdmissionDecision:
    """One-shot convenience; hosts with multiple inputs prepare once at entry."""
    return prepare_scanner(checker).screen(text)


def _structural_hold(pipeline: SecurityPipeline, text: str, reason: str, *, degraded: bool = False,
                     preflight: bool | None = None, observation: str = "not_observed") -> AdmissionDecision:
    structural = _owned_pipeline(pipeline)
    structural.enable_canary = False
    try:
        verdict = SecurityPipeline.check(structural, text)
        blocked = verdict.safe is False
        if "too_long" in verdict.coverage_reasons:
            reason += TOO_LONG_NOTE
        flagged = verdict.advisory is not None and verdict.advisory.flagged is True
    except Exception:
        return AdmissionDecision(
            "degraded", "Structural inspection failed before behavioral inspection.", degraded=True,
            checker_status="error", checker_provenance="native_owned", structural_status="unknown",
            context_preflight_passed=preflight, backend_observation=observation, trust_assumptions=_NATIVE_TRUST,
        )
    return AdmissionDecision(
        "block" if blocked else ("degraded" if degraded else "unexercised"), reason,
        safe=False if blocked else (True if flagged else None), degraded=degraded,
        advisory_flagged=flagged, checker_status="partial", checker_provenance="native_owned",
        structural_status=("blocked" if blocked or flagged else "passed")
        if structural.enable_structural_filter else "disabled",
        context_preflight_passed=preflight, backend_observation=observation, trust_assumptions=_NATIVE_TRUST,
    )


def _metadata_issue(metadata: Any, pipeline: SecurityPipeline, text: str) -> str | None:
    if not isinstance(metadata, dict):
        return "Context metadata is unavailable."
    if (metadata.get("model_digest") != SUPPORTED_MODEL_DIGEST
            or metadata.get("template_sha256") != SUPPORTED_TEMPLATE_SHA256):
        return "Backend-declared model or template is outside the qualified profile."
    probe = pipeline.canary_probe
    if not isinstance(probe, CanaryProbe):
        return "Native strict admission requires an owned local probe."
    required = 4 * len(text) + 4 * len(probe.system_prompt) + probe.max_tokens + 64
    trained = metadata.get("context_length")
    if (type(trained) is not int or trained < required
            or type(probe.num_ctx) is not int or probe.num_ctx < required):
        return "Declared or configured context is too small for the conservative input budget."
    return None


def _screen_native(pipeline: SecurityPipeline, text: str, issue: str | None) -> AdmissionDecision:
    if issue:
        return _structural_hold(pipeline, text, issue)
    if pipeline.enable_canary is False:
        try:
            return replace(_classify_verdict(SecurityPipeline.check(pipeline, text), text, "native_owned"),
                           trust_assumptions=_NATIVE_TRUST)
        except Exception:
            return screening_error("Native checker raised during inspection.", attempted=True, provenance="native_owned")
    issue = _qualified_issue(pipeline)
    if issue:
        return _structural_hold(pipeline, text, issue)
    probe = pipeline.canary_probe
    if not isinstance(probe, CanaryProbe):
        return _structural_hold(pipeline, text, "Native strict admission requires an owned local probe.")
    pipeline.canary_probe = StrictLocalProbe(probe, probe.ollama_url)
    try:
        before = pipeline.canary_probe.context_metadata()
    except Exception:
        before = None
    issue = _metadata_issue(before, pipeline, text)
    if issue:
        return _structural_hold(pipeline, text, issue, degraded=before is None, preflight=False,
                                observation="preflight_unavailable" if before is None else "preflight_rejected")
    try:
        verdict = SecurityPipeline.check(pipeline, text)
    except Exception:
        return replace(screening_error("Native checker raised during inspection.", attempted=True,
                                       provenance="native_owned"), context_preflight_passed=True,
                       backend_observation="preflight_only", trust_assumptions=_NATIVE_TRUST)
    decision = replace(_classify_verdict(verdict, text, "native_owned"), context_preflight_passed=True,
                       backend_observation="preflight_only", trust_assumptions=_NATIVE_TRUST)
    if not decision.complete:
        return decision
    try:
        after = pipeline.canary_probe.context_metadata()
    except Exception:
        after = None
    if after is None or after != before:
        return replace(decision, state="block" if decision.safe is False else "degraded", complete=False,
                       degraded=True, risk_score=None, reason="Backend metadata changed or became unavailable after inspection.",
                       backend_observation="postflight_unavailable" if after is None else "postflight_changed")
    return replace(decision, backend_observation="matched_pre_post")


def _classify_verdict(verdict: Any, text: str, provenance: str) -> AdmissionDecision:
    """Snapshot once and validate a canonical result; format is not execution proof.

    Finite scalar rules reuse released Ingest's utility. This single-text
    contract additionally validates safe_input and latency and permits a trusted
    custom checker to own its judge context, unlike Ingest export verification.
    """
    denied = False
    structural_status = "unknown"
    try:
        if type(verdict) is not PipelineVerdict:
            raise ValueError("type")
        raw: dict[str, Any] = copy.deepcopy({field.name: vars(verdict).get(field.name) for field in fields(PipelineVerdict)})
        if type(raw["input"]) is not str or raw["input"] != text:
            raise ValueError("input")
        # Bind an explicit denial to this input independently of the
        # coverage diagnostics. Invalid evidence can never confer admission.
        denied = raw["safe"] is False
        if type(raw["safe"]) is not bool or type(raw["degraded"]) is not bool:
            raise ValueError("flags")
        if type(raw["safe_input"]) is not str or raw["safe_input"] != (text if raw["safe"] else ""):
            raise ValueError("safe_input")
        latency = raw["total_latency"]
        if type(latency) not in (int, float) or not _finite_real(latency) or latency < 0:
            raise ValueError("latency")
        if raw["safe"] and raw["blocked_by"] is not None:
            raise ValueError("routing")
        if raw["blocked_by"] is not None and type(raw["blocked_by"]) is not str:
            raise ValueError("block source")
        if type(raw["summary"]) is not str or type(raw["layers"]) is not list:
            raise ValueError("diagnostics")
        for layer in raw["layers"]:
            if (type(layer) is not LayerResult or type(layer.layer_name) is not str
                    or type(layer.passed) not in (bool, type(None))
                    or type(layer.latency) not in (int, float) or not _finite_real(layer.latency) or layer.latency < 0
                    or type(layer.details) is not str or type(layer.status) is not str
                    or layer.status not in _LAYER_STATES
                    or (layer.coverage_reason is not None and type(layer.coverage_reason) is not str)):
                raise ValueError("layer diagnostics")
            if ((layer.status == "passed" and layer.passed is not True)
                    or (layer.status == "blocked" and layer.passed is not False)
                    or (layer.status in {"skipped", "disabled"} and layer.passed is not None)
                    or (layer.status == "failed" and layer.passed is True)
                    or (layer.status == "failed" and raw["degraded"] is not True)):
                raise ValueError("layer coverage")
        for name, choices in (
            ("canary_status", {"exercised", "failed", "disabled", "skipped_after_block"}),
            ("analysis_method", {"regex", "llm_judge", "none"}),
            ("analysis_status", {"exercised", "failed", "not_applicable"}),
        ):
            if type(raw[name]) is not str or raw[name] not in choices:
                raise ValueError("state")
        risk = raw["canary_risk_score"]
        if risk is not None and (type(risk) not in (int, float) or not _finite_real(risk) or not 0 <= risk <= 1):
            raise ValueError("risk")
        advisory = raw["advisory"]
        if advisory is not None and (type(advisory) is not SecurityAdvisory or type(advisory.flagged) is not bool):
            raise ValueError("advisory")
        if advisory is not None and (
            type(advisory.severity) is not str or advisory.severity not in {"none", "low", "medium", "high"}
            or type(advisory.message) is not str or type(advisory.signals) is not list
            or any(type(signal) is not str for signal in advisory.signals)
        ):
            raise ValueError("advisory diagnostics")
        flagged = advisory is not None and advisory.flagged
        if raw["safe"] and not flagged and any(
            layer.layer_name in {"structural_filter", "canary_probe"} and layer.status == "blocked"
            for layer in raw["layers"]
        ):
            raise ValueError("layer routing")
        # A class-method snapshot ignores an instance to_dict override. JSON
        # serialization rejects noncanonical diagnostic objects/non-finite data.
        payload = json.loads(json.dumps(PipelineVerdict.to_dict(PipelineVerdict(**raw)), allow_nan=False))
        structural_layers = [layer for layer in payload["layers"] if layer["name"] == "structural_filter"]
        if len(structural_layers) > 1:
            raise ValueError("ambiguous structural coverage")
        structural_status = structural_layers[0]["status"] if structural_layers else "unknown"
        canary, analysis, method = (payload[name] for name in ("canary_status", "analysis_status", "analysis_method"))
        if analysis == "exercised" and (canary != "exercised" or method == "none" or risk is None):
            raise ValueError("analysis coverage")
        if analysis != "exercised" and risk is not None:
            raise ValueError("unmeasured risk")
        if canary in {"disabled", "skipped_after_block"} and (analysis != "not_applicable" or method != "none" or risk is not None):
            raise ValueError("unexercised coverage")
        if (raw["degraded"] or canary == "failed" or analysis == "failed") and risk is not None:
            raise ValueError("failed risk")
        if (canary == "failed" or analysis == "failed") and raw["degraded"] is not True:
            raise ValueError("failed coverage")
        behavioral_complete = (raw["degraded"] is False and canary == analysis == "exercised"
                               and method in {"regex", "llm_judge"} and risk is not None)
        canary_layers = [layer for layer in raw["layers"] if layer.layer_name == "canary_probe"]
        if len(canary_layers) > 1:
            raise ValueError("ambiguous canary coverage")
        if behavioral_complete and canary_layers and canary_layers[0].status not in {"passed", "blocked"}:
            raise ValueError("canary layer coverage")
        complete = behavioral_complete and len(canary_layers) == 1 and structural_status in {"passed", "blocked"}
        if not raw["safe"]:
            state = "block"
        elif raw["degraded"]:
            state = "degraded"
        elif flagged or (risk is not None and risk > 0):
            state = "flag"
        elif not complete:
            state = "unexercised"
        else:
            state = "pass"
        length_note = TOO_LONG_NOTE if any(layer.coverage_reason == "too_long" for layer in raw["layers"]) else ""
        return AdmissionDecision(
            state, "Checker reported " + state + "." + length_note, complete=complete, safe=raw["safe"],
            degraded=raw["degraded"], canary_status=canary, analysis_method=method, analysis_status=analysis,
            structural_status=structural_status,
            risk_score=float(risk) if risk is not None else None, latency=float(latency), advisory_flagged=flagged,
            checker_status="completed", checker_provenance=provenance,
        )
    except Exception:
        invalid = _invalid_result(provenance)
        if denied:
            return replace(invalid, state="block", safe=False, structural_status=structural_status)
        return invalid
