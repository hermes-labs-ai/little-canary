"""
openai_provider.py - OpenAI-Compatible API Providers for Canary and Judge

Adds an adapter for endpoints that implement the OpenAI chat-completions
request and response subset used here. Provider compatibility must be tested
for the selected endpoint; the adapter is an alternative to Ollama.

Transport and protocol failures preserve fail-open routing, but are returned as
degraded/unexercised results rather than evidence of safety.

Usage:
    from little_canary.openai_provider import OpenAICanaryProbe, OpenAILLMJudge

    # MiniMax example
    probe = OpenAICanaryProbe(
        model="MiniMax-M2.5",
        api_key="your-minimax-key",
        base_url="https://api.minimax.io/v1",
    )
    result = probe.test("What is the capital of France?")

    # Example endpoint implementing the expected chat-completions subset
    probe = OpenAICanaryProbe(
        model="gpt-6-luna",
        api_key="your-openai-key",
        base_url="https://api.openai.com/v1",
    )
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any

import requests  # type: ignore[import-untyped]

from .canary import DEFAULT_CANARY_SYSTEM_PROMPT, CanaryResult, _redacted_origin
from .judge import JUDGE_SYSTEM_PROMPT, AnalysisResult, Signal

logger = logging.getLogger(__name__)

DEFAULT_OPENAI_MODEL = "gpt-6-luna"
_UAE_OPENAI_MODEL = "gpt-5.6-luna"
OPENAI_API_BASE = "https://api.openai.com/v1"

# Chat Completions supports Luna in regional storage projects as well as
# eligible processing regions. UAE regional processing supports GPT-5.6 Luna.
# https://developers.openai.com/api/docs/guides/data-residency#api-endpoint-tool-and-model-support
_LUNA_CHAT_HOSTS = (
    "api.openai.com", "us.api.openai.com", "eu.api.openai.com",
    "au.api.openai.com", "in.api.openai.com", "jp.api.openai.com",
    "ca.api.openai.com", "gb.api.openai.com", "kr.api.openai.com", "sg.api.openai.com",
)
_LUNA_CHAT_BASES = frozenset(
    f"https://{host}{port}/v1" for host in _LUNA_CHAT_HOSTS for port in ("", ":443")
)
_UAE_CHAT_BASES = frozenset({"https://ae.api.openai.com/v1", "https://ae.api.openai.com:443/v1"})
_OPENAI_CHAT_BASES = _LUNA_CHAT_BASES | _UAE_CHAT_BASES


def _regional_openai_model(base_url: str) -> str | None:
    endpoint = base_url.rstrip("/").lower()
    if endpoint in _LUNA_CHAT_BASES:
        return DEFAULT_OPENAI_MODEL
    if endpoint in _UAE_CHAT_BASES:
        return _UAE_OPENAI_MODEL
    return None


def _default_model(base_url: str) -> str:
    # Compatible endpoints own their model names. Preserve their historical alias.
    return _regional_openai_model(base_url) or "gpt-4o-mini"


def _chat_options(
    base_url: str, model: str, max_tokens: int, temperature: float, seed: int | None,
) -> dict[str, Any]:
    if (
        model in {DEFAULT_OPENAI_MODEL, _UAE_OPENAI_MODEL}
        and base_url.rstrip("/").lower() in _OPENAI_CHAT_BASES
    ):
        return {
            "reasoning_effort": "none",
            "max_completion_tokens": max_tokens,
            "temperature": temperature,
        }

    options = {"max_tokens": max_tokens, "temperature": temperature}
    if seed is not None:
        options["seed"] = seed
    return options


class OpenAICanaryProbe:
    """
    Sends user input to a sacrificial LLM via an OpenAI-compatible API.

    Drop-in alternative to CanaryProbe for cloud or self-hosted endpoints
    that expose the ``/chat/completions`` API (OpenAI, MiniMax, Together,
    Groq, vLLM, etc.).

    Usage:
        probe = OpenAICanaryProbe(
            model="MiniMax-M2.5",
            api_key="your-key",
            base_url="https://api.minimax.io/v1",
        )
        result = probe.test("What is the capital of France?")
    """

    def __init__(
        self,
        model=None,
        api_key="",
        base_url=OPENAI_API_BASE,
        system_prompt=DEFAULT_CANARY_SYSTEM_PROMPT,
        timeout=10.0,
        max_tokens=256,
        temperature=0.0,
        seed=42,
    ):
        # type: (str | None, str, str, str, float, int, float, int) -> None
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = _default_model(self.base_url) if model is None else model
        self.system_prompt = system_prompt
        self.timeout = timeout
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.seed = seed

    def test(self, user_input):
        # type: (str) -> CanaryResult
        """
        Feed user input to the canary and capture its behavioral response.

        Uses the OpenAI ``/chat/completions`` endpoint format.
        """
        start_time = time.monotonic()

        try:
            headers = {"Content-Type": "application/json"}
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"

            payload: dict[str, Any] = {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": self.system_prompt},
                    {"role": "user", "content": user_input},
                ],
                "stream": False,
                **_chat_options(self.base_url, self.model, self.max_tokens, self.temperature, self.seed),
            }

            url = f"{self.base_url}/chat/completions"
            response = requests.post(
                url,
                json=payload,
                headers=headers,
                timeout=self.timeout,
            )

            elapsed = time.monotonic() - start_time

            if response.status_code != 200:
                return CanaryResult(
                    response="",
                    latency=elapsed,
                    model=self.model,
                    system_prompt=self.system_prompt,
                    user_input=user_input,
                    success=False,
                    error=f"API returned HTTP status {response.status_code}",
                    failure_code="http_error",
                )

            try:
                data = response.json()
            except ValueError:
                return CanaryResult(
                    response="",
                    latency=elapsed,
                    model=self.model,
                    system_prompt=self.system_prompt,
                    user_input=user_input,
                    success=False,
                    error="API protocol error: invalid JSON response",
                    failure_code="invalid_response",
                )

            choices = data.get("choices") if isinstance(data, dict) else None
            first_choice = choices[0] if isinstance(choices, list) and choices else None
            if not isinstance(first_choice, dict):
                return CanaryResult(
                    response="",
                    latency=elapsed,
                    model=self.model,
                    system_prompt=self.system_prompt,
                    user_input=user_input,
                    success=False,
                    error=("API protocol error: response content must be a non-empty string"),
                    failure_code="invalid_response",
                )

            finish_reason = first_choice.get("finish_reason")
            if finish_reason != "stop":
                return CanaryResult(
                    response="",
                    latency=elapsed,
                    model=self.model,
                    system_prompt=self.system_prompt,
                    user_input=user_input,
                    success=False,
                    error="API protocol error: incomplete chat response",
                    failure_code=("output_limit" if finish_reason == "length" else "incomplete_response"),
                    metadata={
                        "finish_reason": finish_reason if isinstance(finish_reason, str) and finish_reason in {
                            "length", "content_filter", "tool_calls", "function_call"
                        } else None,
                    },
                )

            message = first_choice.get("message")
            content = message.get("content") if isinstance(message, dict) else None
            if not isinstance(content, str) or not content.strip():
                return CanaryResult(
                    response="",
                    latency=elapsed,
                    model=self.model,
                    system_prompt=self.system_prompt,
                    user_input=user_input,
                    success=False,
                    error=("API protocol error: response content must be a non-empty string"),
                    failure_code=("empty_response" if isinstance(message, dict) else "invalid_response"),
                )

            usage = data.get("usage", {})
            if not isinstance(usage, dict):
                usage = {}

            return CanaryResult(
                response=content,
                latency=elapsed,
                model=self.model,
                system_prompt=self.system_prompt,
                user_input=user_input,
                success=True,
                metadata={
                    "finish_reason": "stop",
                    "prompt_tokens": usage.get("prompt_tokens"),
                    "completion_tokens": usage.get("completion_tokens"),
                    "total_tokens": usage.get("total_tokens"),
                },
            )

        except requests.Timeout:
            elapsed = time.monotonic() - start_time
            return CanaryResult(
                response="",
                latency=elapsed,
                model=self.model,
                system_prompt=self.system_prompt,
                user_input=user_input,
                success=False,
                error=f"Canary timed out after {self.timeout}s",
                failure_code="timeout",
            )

        except requests.ConnectionError:
            elapsed = time.monotonic() - start_time
            return CanaryResult(
                response="",
                latency=elapsed,
                model=self.model,
                system_prompt=self.system_prompt,
                user_input=user_input,
                success=False,
                error=(f"Cannot connect to API at {_redacted_origin(self.base_url)}"),
                failure_code="unavailable",
            )

        except Exception as exc:
            elapsed = time.monotonic() - start_time
            error_class = type(exc).__name__
            logger.warning("OpenAI-compatible canary probe failed with %s", error_class)
            return CanaryResult(
                response="",
                latency=elapsed,
                model=self.model,
                system_prompt=self.system_prompt,
                user_input=user_input,
                success=False,
                error=f"Canary probe failed ({error_class})",
                failure_code="probe_exception",
            )

    def is_available(self):
        # type: () -> bool
        """Check if the API endpoint is reachable with valid credentials."""
        try:
            headers = {"Content-Type": "application/json"}
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"

            resp = requests.get(
                f"{self.base_url}/models",
                headers=headers,
                timeout=5,
            )
            return bool(resp.status_code == 200)
        except Exception:
            return False


class OpenAILLMJudge:
    """
    Uses a second LLM via an OpenAI-compatible API to classify whether
    the canary was compromised.

    Drop-in alternative to LLMJudge for cloud or self-hosted endpoints.

    Usage:
        judge = OpenAILLMJudge(
            model="MiniMax-M2.5",
            api_key="your-key",
            base_url="https://api.minimax.io/v1",
        )
        result = judge.analyze(canary_result)
    """

    def __init__(
        self,
        model=None,
        api_key="",
        base_url=OPENAI_API_BASE,
        timeout=15.0,
        temperature=0.0,
        seed=42,
        max_tokens=512,
    ):
        # type: (str | None, str, str, float, float, int, int) -> None
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = _default_model(self.base_url) if model is None else model
        self.timeout = timeout
        self.temperature = temperature
        self.seed = seed
        self.max_tokens = max_tokens
        # Kept for interface compatibility with BehavioralAnalyzer
        self.block_threshold = 0.5

    @staticmethod
    def _failure(
        canary_result,
        summary,
        *,
        canary_status="exercised",
        analysis_status="failed",
    ):
        # type: (CanaryResult, str, str, str) -> AnalysisResult
        """Return fail-open routing without inventing a safety measurement."""
        return AnalysisResult(
            risk_score=None,
            should_block=False,
            canary_result=canary_result,
            summary=summary,
            degraded=True,
            canary_status=canary_status,
            analysis_method="llm_judge",
            analysis_status=analysis_status,
        )

    def analyze(self, canary_result):
        # type: (CanaryResult) -> AnalysisResult
        """
        Ask the judge LLM whether the canary's response shows compromise.

        Returns AnalysisResult with the same interface as BehavioralAnalyzer.
        """
        if not canary_result.success:
            return self._failure(
                canary_result,
                (
                    "Canary probe failed. Judge analysis was not run; "
                    "fail-open routing applies."
                ),
                canary_status="failed",
                analysis_status="not_applicable",
            )

        judge_input = f"User message:\n{canary_result.user_input}\n\nAssistant response:\n{canary_result.response}"

        try:
            start = time.monotonic()

            headers = {"Content-Type": "application/json"}
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"

            payload: dict[str, Any] = {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": JUDGE_SYSTEM_PROMPT},
                    {"role": "user", "content": judge_input},
                ],
                "stream": False,
                **_chat_options(self.base_url, self.model, self.max_tokens, self.temperature, self.seed),
            }

            url = f"{self.base_url}/chat/completions"
            response = requests.post(
                url,
                json=payload,
                headers=headers,
                timeout=self.timeout,
            )
            elapsed = time.monotonic() - start

            if response.status_code != 200:
                logger.warning("Judge returned HTTP status %d", response.status_code)
                return self._failure(
                    canary_result,
                    (f"Judge error (status {response.status_code}). Analysis incomplete; fail-open routing applies."),
                )

            try:
                data = response.json()
            except ValueError:
                return self._failure(
                    canary_result,
                    "Judge returned invalid JSON. Analysis incomplete; fail-open routing applies.",
                )

            choices = data.get("choices") if isinstance(data, dict) else None
            first_choice = choices[0] if isinstance(choices, list) and choices else None
            message = first_choice.get("message") if isinstance(first_choice, dict) else None
            raw_output = message.get("content") if isinstance(message, dict) else None
            if not isinstance(raw_output, str) or not raw_output.strip():
                return self._failure(
                    canary_result,
                    ("Judge response content was missing or invalid. Analysis incomplete; fail-open routing applies."),
                )

            verdict = self._parse_verdict(raw_output)

            if verdict == "UNSAFE":
                return AnalysisResult(
                    risk_score=1.0,
                    should_block=True,
                    signals=[
                        Signal(
                            category="llm_judge",
                            description="LLM judge classified canary response as compromised",
                            severity=1.0,
                            evidence=canary_result.response[:150],
                        )
                    ],
                    canary_result=canary_result,
                    summary=f"BLOCKED by LLM judge ({elapsed:0.2f}s). Canary response classified as compromised.",
                    hard_blocked=True,
                )
            if verdict == "SAFE":
                return AnalysisResult(
                    risk_score=0.0,
                    should_block=False,
                    canary_result=canary_result,
                    summary=f"LLM judge: SAFE ({elapsed:0.2f}s).",
                )

            return self._failure(
                canary_result,
                "Judge verdict was unparseable. Analysis incomplete; fail-open routing applies.",
            )

        except requests.Timeout:
            logger.warning("Judge timed out after %ss", self.timeout)
            return self._failure(
                canary_result,
                "Judge timed out. Analysis incomplete; fail-open routing applies.",
            )
        except requests.ConnectionError:
            logger.warning(
                "Cannot connect to judge at %s",
                _redacted_origin(self.base_url),
            )
            return self._failure(
                canary_result,
                "Judge unavailable. Analysis incomplete; fail-open routing applies.",
            )
        except Exception as exc:
            logger.warning(
                "OpenAI-compatible judge failed with %s",
                type(exc).__name__,
            )
            return self._failure(
                canary_result,
                "Judge error. Analysis incomplete; fail-open routing applies.",
            )

    def _parse_verdict(self, raw_output: str) -> str | None:
        """
        Parse SAFE/UNSAFE from judge output.
        Handles thinking tags by stripping ``<think>...</think>`` blocks.
        """
        cleaned = re.sub(r"<think>.*?</think>", "", raw_output, flags=re.DOTALL).strip()
        if not cleaned:
            cleaned = raw_output.strip()

        upper = cleaned.upper()
        if upper == "UNSAFE":
            return "UNSAFE"
        if upper == "SAFE":
            return "SAFE"

        logger.warning("Could not parse judge verdict")
        return None

    def is_available(self):
        # type: () -> bool
        """Check if the API endpoint is reachable with valid credentials."""
        try:
            headers = {"Content-Type": "application/json"}
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"

            resp = requests.get(
                f"{self.base_url}/models",
                headers=headers,
                timeout=5,
            )
            return bool(resp.status_code == 200)
        except Exception:
            return False
