"""Opt-in strict admission for host examples; pipeline defaults are unchanged.

This boundary accepts only complete, exercised, zero-risk results. It does not
authenticate a source or prove that content is harmless. Hosts must separately
refuse unsupported or partially extracted content before calling this helper.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, replace
from typing import Any

from .pipeline import PipelineVerdict, SecurityAdvisory, SecurityPipeline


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


def screen_for_admission(checker: Any, text: str) -> AdmissionDecision:
    """Screen one fully extracted text; checker errors and invalid results hold.

    ``checker`` exposes ``check(text)`` or is callable. Unlike pipeline routing,
    this explicitly selected policy also holds flags and incomplete coverage.
    Result metadata contains neither the input nor a model response.
    """
    if not isinstance(text, str) or not text.strip():
        return AdmissionDecision("unexercised", "No complete non-empty text to inspect.")
    try:
        check = getattr(checker, "check", None)
        if not callable(check):
            check = checker if callable(checker) else None
        if check is None:
            return _failure("Checker is not callable.")
        verdict = check(text)
    except Exception:
        return _failure("Checker raised; inspection did not complete.")
    try:
        decision = _classify_verdict(verdict, text)
        pipeline = checker if type(checker) is SecurityPipeline else getattr(checker, "__self__", None)
        if type(pipeline) is SecurityPipeline and decision.complete:
            issue = _native_context_issue(pipeline, text)
            if issue:
                return replace(
                    decision, state="block" if decision.state == "block" else "unexercised",
                    reason=issue, complete=False, context_verified=False,
                )
            return replace(decision, context_verified=True)
        return decision
    except Exception:
        return _failure("Checker returned malformed verdict fields.")


def _native_context_issue(pipeline: SecurityPipeline, text: str) -> str | None:
    """Conservative Ollama context check, scoped to the submitted native input.

    Custom injected checkers are trusted implementations of their own coverage
    contract; their results have ``context_verified=None``. This is not source
    authentication or proof that a remote backend honors its advertised window.
    """
    if pipeline.provider != "ollama" or pipeline.use_judge:
        return "Native context verification supports Ollama with regex analysis only."
    probe = pipeline.canary_probe
    if (
        type(probe.system_prompt) is not str
        or type(probe.max_tokens) is not int or probe.max_tokens < 1
        or type(probe.num_ctx) is not int or probe.num_ctx < 1
    ):
        return "Native canary requires an explicit positive context window for strict admission."
    required = 4 * len(text) + 4 * len(probe.system_prompt) + probe.max_tokens + 64
    if probe.num_ctx < required:
        return "Configured native canary context cannot cover the conservative input budget."
    trained = probe.context_length()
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
