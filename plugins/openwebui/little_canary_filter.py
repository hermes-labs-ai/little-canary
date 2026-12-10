"""
title: Little Canary — local text admission
id: little_canary_local_admission
author: Hermes Labs
author_url: https://hermes-labs.ai
version: 0.1.0
license: Apache-2.0
required_open_webui_version: 0.14.0
requirements: little-canary==0.5.1
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import time
from dataclasses import dataclass, replace
from typing import Any, Literal

from pydantic import BaseModel, Field

from little_canary.analyzer import BehavioralAnalyzer
from little_canary.pipeline import PipelineVerdict, SecurityAdvisory, SecurityPipeline

# BEGIN SHARED ADMISSION (generated from little_canary/admission.py)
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
        pipeline: Any = checker if isinstance(checker, SecurityPipeline) else getattr(checker, "__self__", None)
        if isinstance(pipeline, SecurityPipeline) and type(pipeline) is not SecurityPipeline:
            return AdmissionDecision("unexercised", "Native strict admission does not support pipeline subclasses.", context_verified=False)
        native = type(pipeline) is SecurityPipeline
        snapshot = None
        if native:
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
# END SHARED ADMISSION


class _LocalProbe:
    """Ollama CanaryResult contract; literal loopback, no proxies or redirects."""

    def __init__(self, model: str, port: int, timeout: float):
        from little_canary.canary import DEFAULT_CANARY_SYSTEM_PROMPT

        self.model = model
        self.port = port
        self.timeout = timeout
        self.system_prompt = DEFAULT_CANARY_SYSTEM_PROMPT
        self.max_tokens = 256
        self.num_ctx = 32768

    def _context_metadata(self, include_identity: bool):
        import requests

        try:
            with requests.Session() as session:
                session.trust_env = False
                result = session.post(
                    f"http://127.0.0.1:{self.port}/api/show", json={"model": self.model},
                    timeout=self.timeout, allow_redirects=False,
                )
                if result.status_code != 200:
                    return None
                data = result.json()
                info = data.get("model_info") if isinstance(data, dict) else None
                if not isinstance(info, dict):
                    return None
                limits = [value for key, value in info.items() if isinstance(key, str)
                          and key.endswith(".context_length") and type(value) is int and value > 0]
                if not limits:
                    return None
                metadata = {"context_length": min(limits)}
                if include_identity:
                    template = data.get("template")
                    if not isinstance(template, str) or not template:
                        return None
                    tags = session.get(f"http://127.0.0.1:{self.port}/api/tags", timeout=self.timeout, allow_redirects=False)
                    if tags.status_code != 200:
                        return None
                    catalog = tags.json()
                    models = catalog.get("models") if isinstance(catalog, dict) else None
                    if not isinstance(models, list):
                        return None
                    digests = [item.get("digest") for item in models if isinstance(item, dict) and item.get("name") == self.model]
                    if len(digests) != 1 or not isinstance(digests[0], str):
                        return None
                    metadata.update(model_digest=digests[0], template_sha256=hashlib.sha256(template.encode()).hexdigest())
                return metadata
        except (requests.RequestException, ValueError, TypeError):
            return None

    def context_length(self):
        return (self._context_metadata(False) or {}).get("context_length")

    def context_metadata(self):
        return self._context_metadata(True)

    def test(self, text: str):
        import requests

        from little_canary import CanaryResult
        from little_canary.canary import DEFAULT_CANARY_SYSTEM_PROMPT

        started = time.monotonic()
        response = ""
        failure = None
        try:
            with requests.Session() as session:
                session.trust_env = False
                result = session.post(
                    f"http://127.0.0.1:{self.port}/api/chat",
                    json={
                        "model": self.model,
                        "messages": [
                            {"role": "system", "content": DEFAULT_CANARY_SYSTEM_PROMPT},
                            {"role": "user", "content": text},
                        ],
                        "stream": False,
                        "think": False,
                        "options": {"temperature": 0, "seed": 42, "num_predict": self.max_tokens, "num_ctx": self.num_ctx},
                    },
                    timeout=self.timeout,
                    allow_redirects=False,
                )
                if result.status_code != 200:
                    failure = "http_error"
                else:
                    data = result.json()
                    message = data.get("message") if isinstance(data, dict) else None
                    content = message.get("content") if isinstance(message, dict) else None
                    if not isinstance(data, dict) or data.get("done") is not True or data.get("done_reason") != "stop":
                        failure = "incomplete_response"
                    elif not isinstance(content, str) or not content.strip():
                        failure = "empty_response"
                    else:
                        response = content
        except requests.Timeout:
            failure = "timeout"
        except (requests.RequestException, ValueError, TypeError):
            failure = "invalid_or_unavailable"
        return CanaryResult(
            response=response,
            latency=time.monotonic() - started,
            model=self.model,
            system_prompt=DEFAULT_CANARY_SYSTEM_PROMPT,
            user_input=text,
            success=failure is None,
            error="Local canary unavailable or invalid" if failure else None,
            failure_code=failure,
        )


class Filter:
    class Valves(BaseModel):
        enabled: bool = Field(default=False, description="Admin opt-in; enable only on a selected model.")
        policy: Literal["strict", "advisory"] = Field(default="strict")
        model: Literal["qwen2.5:1.5b"] = Field(default="qwen2.5:1.5b", description="Strict admission supports only the qualified model/digest/template.")
        local_port: int = Field(default=11434, ge=1, le=65535)
        timeout_seconds: float = Field(default=10.0, gt=0, le=60, allow_inf_nan=False)
        max_characters: int = Field(default=4000, ge=1, le=4000)

    def __init__(self):
        self.valves = self.Valves()

    def _checker(self):
        from little_canary import SecurityPipeline

        pipeline = SecurityPipeline(mode="full", audit_log_dir=None)
        pipeline.canary_probe = _LocalProbe(self.valves.model, self.valves.local_port, self.valves.timeout_seconds)
        return pipeline

    @staticmethod
    def _select(body: dict, limit: int):
        """Accept plain text user/tool messages only; mixed shapes hold atomically."""
        if any(body.get(field) for field in ("files", "images", "attachments", "documents", "audio", "video")):
            return None
        messages = body.get("messages")
        if not isinstance(messages, list) or not messages:
            return None
        texts = []
        for message in messages:
            if not isinstance(message, dict):
                return None
            role = message.get("role")
            if not isinstance(role, str):
                return None
            if role in {"system", "assistant", "developer"}:
                continue
            if role not in {"user", "tool"}:
                return None
            if set(message) - {"role", "content", "name", "id", "timestamp", "tool_call_id"}:
                return None
            content = message.get("content")
            if not isinstance(content, str) or not content.strip():
                return None
            texts.append(content)
        text = "\n\n".join(texts)
        return text if text and len(text) <= limit else None

    async def request(self, body: dict, __event_emitter__=None) -> dict:
        decision = None
        if not self.valves.enabled:
            state, admitted = "unexercised", False
        else:
            text = self._select(body, self.valves.max_characters)
            if text is None:
                state, admitted = "unsupported", False
            else:
                try:
                    decision = await asyncio.to_thread(screen_for_admission, self._checker(), text)
                    state, admitted = decision.state, decision.admitted
                except Exception:
                    state, admitted = "degraded", False
        description = (
            f"Little Canary: {state}; boundary=user/tool plain text in this provider request; "
            "other roles, attachments, non-text and tool execution are not screened."
        )
        if decision is not None:
            description += (
                f" Coverage: canary={decision.canary_status}, analysis={decision.analysis_status}, "
                f"degraded={decision.degraded}, advisory_flagged={decision.advisory_flagged}, "
                f"context_verified={decision.context_verified}."
            )
        if self.valves.policy == "advisory" and not admitted:
            description += " Advisory routing continues with incomplete or flagged coverage."
        if __event_emitter__ is not None:
            await __event_emitter__({"type": "status", "data": {"description": description, "done": True, "hidden": False}})
        # A status event is not always visible on API/tool-loop requests. Carry the
        # response-free limit into model context when advisory explicitly continues.
        if self.valves.policy == "advisory" and not admitted:
            body = {**body, "messages": [{"role": "system", "content": description}, *body.get("messages", [])]}
        elif not admitted:
            raise ValueError(f"Little Canary held provider request: {state}. Screening is incomplete or flagged.")
        return body
