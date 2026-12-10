"""Opt-in strict admission for host examples; pipeline defaults are unchanged.

This boundary accepts only complete, exercised, zero-risk results. It does not
authenticate a source or prove that content is harmless. Hosts must separately
refuse unsupported or partially extracted content before calling this helper.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, replace
from typing import Any

from .analyzer import BehavioralAnalyzer
from .canary import CanaryProbe
from .pipeline import PipelineVerdict, SecurityAdvisory, SecurityPipeline

SUPPORTED_MODEL_DIGEST = "65ec06548149b04c096a120e4a6da9d4017ea809c91734ea5631e89f96ddc57b"
SUPPORTED_TEMPLATE_SHA256 = "eb4402837c7829a690fa845de4d7f3fd842c2adee476d5341da8a46ea9255175"


@dataclass(frozen=True)
class AdmissionDecision:
    """Response-free decision. Only ``pass`` admits under the strict policy."""

    state: str
    reason: str
    complete: bool = False
    safe: bool | None = None
    degraded: bool = False
    canary_status: str = "disabled"
    analysis_method: str = "none"
    analysis_status: str = "not_applicable"
    risk_score: float | None = None
    latency: float | None = None
    advisory_flagged: bool = False
    context_verified: bool | None = None

    @property
    def admitted(self) -> bool:
        return self.state == "pass" and self.complete

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "admitted": self.admitted,
            "reason": self.reason,
            "complete": self.complete,
            "safe": self.safe,
            "degraded": self.degraded,
            "canary_status": self.canary_status,
            "analysis_method": self.analysis_method,
            "analysis_status": self.analysis_status,
            "risk_score": self.risk_score,
            "latency": self.latency,
            "advisory_flagged": self.advisory_flagged,
            "context_verified": self.context_verified,
        }


def _failure(reason: str) -> AdmissionDecision:
    return AdmissionDecision(
        state="degraded", reason=reason, degraded=True,
        canary_status="failed", analysis_status="failed",
    )


def screen_for_admission(
    checker: Any, text: str, *, trusted_probe_type: type | None = None,
) -> AdmissionDecision:
    """Screen one fully extracted text; checker errors and invalid results hold.

    ``checker`` exposes ``check(text)`` or is callable. Unlike pipeline routing,
    this explicitly selected policy also holds flags and incomplete coverage.
    Result metadata contains neither the input nor a model response.

    Native pipelines require the exact standard probe. A reviewed host may
    explicitly supply one exact ``trusted_probe_type`` for its own transport;
    that implementation is trusted to send the whole input. Subclasses do not
    inherit that trust, and model metadata does not authenticate probe code.
    """
    if not isinstance(text, str) or not text.strip():
        return AdmissionDecision("unexercised", "No complete non-empty text to inspect.")
    try:
        check = getattr(checker, "check", None)
        if not callable(check):
            check = checker if callable(checker) else None
        if check is None:
            return _failure("Checker is not callable.")
        pipeline: Any = checker if isinstance(checker, SecurityPipeline) else getattr(checker, "__self__", None)
        if isinstance(pipeline, SecurityPipeline) and type(pipeline) is not SecurityPipeline:
            return AdmissionDecision("unexercised", "Native strict admission does not support pipeline subclasses.", context_verified=False)
        native = type(pipeline) is SecurityPipeline
        snapshot = None
        if native:
            probe_type = type(pipeline.canary_probe)
            if probe_type is not CanaryProbe and (
                trusted_probe_type is None or probe_type is not trusted_probe_type
            ):
                return AdmissionDecision(
                    "unexercised", "Native strict admission requires an exact reviewed probe type.",
                    context_verified=False,
                )
            snapshot = _native_snapshot(pipeline)
            if any(value is not None for value in snapshot[-1]):
                return AdmissionDecision("unexercised", "Native strict admission does not support callbacks.", context_verified=False)
            if any(name in pipeline.__dict__ for name in ("check", "_run_check", "_fire_callbacks")):
                return AdmissionDecision("unexercised", "Native strict admission does not support method overrides.", context_verified=False)
            if any(name in pipeline.canary_probe.__dict__ for name in ("test", "context_length", "context_metadata")):
                return AdmissionDecision("unexercised", "Native strict admission does not support probe method overrides.", context_verified=False)
            if type(pipeline.analyzer) is not BehavioralAnalyzer or "analyze" in pipeline.analyzer.__dict__:
                return AdmissionDecision("unexercised", "Native strict admission requires the unmodified regex analyzer.", context_verified=False)
            if pipeline.enable_canary:
                issue = _native_context_issue(pipeline, text)
                if issue:
                    return _native_context_hold(pipeline, text, issue)
        verdict = check(text)
    except Exception:
        return _failure("Checker raised; inspection did not complete.")
    try:
        decision = _classify_verdict(verdict, text)
        if native and decision.complete:
            if snapshot != _native_snapshot(pipeline):
                return replace(
                    decision, state="block" if decision.state == "block" else "degraded",
                    reason="Native configuration changed during inspection.", complete=False, context_verified=False,
                    risk_score=None, degraded=True, canary_status="failed", analysis_status="failed",
                )
            return replace(decision, context_verified=True)
        return decision
    except Exception:
        return _failure("Checker returned malformed verdict fields.")


def _native_snapshot(pipeline: SecurityPipeline) -> tuple[Any, ...]:
    probe = pipeline.canary_probe
    return (
        pipeline.provider, pipeline.use_judge, pipeline.enable_canary,
        id(probe), id(pipeline.analyzer), probe.model, probe.system_prompt,
        probe.max_tokens, getattr(probe, "num_ctx", None),
        getattr(probe, "ollama_url", None), getattr(probe, "port", None),
        getattr(probe, "temperature", 0.0), getattr(probe, "seed", 42),
        tuple(getattr(pipeline, name) for name in (
            "_on_block", "_on_flag", "_on_pass", "_on_degraded", "_on_unexercised"
        )),
    )


def _native_context_hold(pipeline: SecurityPipeline, text: str, issue: str) -> AdmissionDecision:
    """Preserve structural detection without running an unverified canary."""
    structural = SecurityPipeline(
        enable_canary=False, enable_structural_filter=pipeline.enable_structural_filter,
        mode=pipeline.mode, max_input_length=pipeline.structural_filter.max_input_length,
        block_threshold=pipeline.block_threshold,
    ).check(text)
    failed = "unavailable" in issue
    flagged = structural.advisory is not None and structural.advisory.flagged
    blocked = structural.safe is False
    return AdmissionDecision(
        "block" if blocked else ("degraded" if failed else "unexercised"),
        issue + (" Structural screening also refused routing." if blocked else ""),
        safe=False if blocked else (True if flagged else None),
        degraded=failed, canary_status="failed" if failed else "disabled",
        advisory_flagged=flagged, context_verified=False,
    )


def _native_context_issue(pipeline: SecurityPipeline, text: str) -> str | None:
    """Conservative Ollama context check, scoped to the submitted native input.

    Custom injected checkers are trusted implementations of their own coverage
    contract; their results have ``context_verified=None``. This is not source
    authentication or proof that a remote backend honors its advertised window.
    """
    if pipeline.provider != "ollama" or pipeline.use_judge:
        return "Native context verification supports Ollama with regex analysis only."
    probe: Any = pipeline.canary_probe
    if (
        type(probe.system_prompt) is not str
        or type(probe.max_tokens) is not int or probe.max_tokens < 1
        or type(probe.num_ctx) is not int or probe.num_ctx < 1
    ):
        return "Native canary requires an explicit positive context window for strict admission."
    required = 4 * len(text) + 4 * len(probe.system_prompt) + probe.max_tokens + 64
    if probe.num_ctx < required:
        return "Configured native canary context cannot cover the conservative input budget."
    metadata = probe.context_metadata()
    if not isinstance(metadata, dict):
        return "Native canary context metadata is unavailable."
    if (probe.model != "qwen2.5:1.5b"
            or metadata.get("model_digest") != SUPPORTED_MODEL_DIGEST
            or metadata.get("template_sha256") != SUPPORTED_TEMPLATE_SHA256):
        return "Native strict admission supports only the pinned Qwen2.5 model and template."
    trained = metadata.get("context_length")
    if type(trained) is not int or trained < required:
        return "Native canary trained context is unavailable or too small for the input budget."
    return None


def _classify_verdict(verdict: Any, text: str) -> AdmissionDecision:
    if type(verdict) is not PipelineVerdict:
        return _failure("Checker returned an invalid verdict type.")
    if type(verdict.input) is not str or verdict.input != text:
        return _failure("Checker verdict does not cover the submitted text.")
    if type(verdict.safe) is not bool or type(verdict.degraded) is not bool:
        return _failure("Checker returned invalid routing or coverage booleans.")
    if verdict.safe and verdict.blocked_by is not None:
        return _failure("Checker returned contradictory routing fields.")
    if (
        type(verdict.canary_status) is not str
        or verdict.canary_status not in {"exercised", "failed", "disabled", "skipped_after_block"}
        or type(verdict.analysis_status) is not str
        or verdict.analysis_status not in {"exercised", "failed", "not_applicable"}
        or type(verdict.analysis_method) is not str
        or verdict.analysis_method not in {"regex", "llm_judge", "none"}
    ):
        return _failure("Checker returned unknown coverage states.")
    risk = verdict.canary_risk_score
    if risk is not None and (
        type(risk) not in (int, float) or not math.isfinite(risk) or not 0 <= risk <= 1
    ):
        return _failure("Checker returned an invalid risk score.")
    advisory = verdict.advisory
    if advisory is not None and (
        not isinstance(advisory, SecurityAdvisory) or type(advisory.flagged) is not bool
    ):
        return _failure("Checker returned an invalid advisory.")
    complete = (
        not verdict.degraded
        and verdict.canary_status == "exercised"
        and verdict.analysis_status == "exercised"
        and verdict.analysis_method in {"regex", "llm_judge"}
        and risk is not None
    )
    metadata: dict[str, Any] = dict(
        complete=complete, safe=verdict.safe, degraded=verdict.degraded,
        canary_status=verdict.canary_status, analysis_method=verdict.analysis_method,
        analysis_status=verdict.analysis_status,
        risk_score=float(risk) if risk is not None else None,
        advisory_flagged=advisory.flagged if advisory is not None else False,
        latency=(float(verdict.total_latency) if type(verdict.total_latency) in (int, float)
                 and math.isfinite(verdict.total_latency) and verdict.total_latency >= 0 else None),
    )
    if not verdict.safe:
        return AdmissionDecision("block", "Pipeline refused routing.", **metadata)
    if verdict.degraded or verdict.canary_status == "failed" or verdict.analysis_status == "failed":
        return AdmissionDecision("degraded", "Inspection dependency failed; coverage is incomplete.", **metadata)
    if not complete:
        return AdmissionDecision("unexercised", "Behavioral inspection was not completely exercised.", **metadata)
    if (advisory is not None and advisory.flagged) or (risk is not None and risk > 0):
        return AdmissionDecision("flag", "Inspection raised risk or an advisory.", **metadata)
    return AdmissionDecision("pass", "Complete exercised inspection reported zero risk.", **metadata)
