#!/usr/bin/env python3
"""Claude Code UserPromptSubmit adapter for Little Canary's loopback HTTP server."""

from __future__ import annotations

import json
import os
import socket
import sys
from http.client import HTTPException
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

DEFAULT_ENDPOINT = "http://127.0.0.1:18421/check"
DEFAULT_TIMEOUT_MS = 3000
# The timeout in hooks/hooks.json must stay above this, or Claude Code stops the hook
# before it can report a missed check or deny the prompt.
MAX_TIMEOUT_MS = 30000
MAX_HOOK_INPUT_BYTES = 1024 * 1024
MAX_RESPONSE_BYTES = 64 * 1024
DIRECT_OPENER = build_opener(ProxyHandler({}))


def _block(reason: str) -> dict[str, Any]:
    return {"decision": "block", "reason": reason}


def _allow(*, system_message: str | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if system_message:
        result["systemMessage"] = system_message
    return result


def _failure(reason: str, failure_mode: str) -> dict[str, Any]:
    message = f"Little Canary screening unavailable: {reason}."
    if failure_mode == "deny":
        return _block(f"{message} Prompt blocked by configured fail-closed policy.")
    return _allow(system_message=f"{message} Claude Code continued because Little Canary is fail-open.")


def _failure_mode(env: dict[str, str]) -> str:
    failure_mode = env.get("LITTLE_CANARY_FAILURE_MODE", "allow").strip().lower()
    if failure_mode not in {"allow", "deny"}:
        raise ValueError("failure mode must be 'allow' or 'deny'")
    return failure_mode


def _settings(env: dict[str, str]) -> tuple[str, int]:
    endpoint = env.get("LITTLE_CANARY_ENDPOINT", DEFAULT_ENDPOINT)
    parsed = urlsplit(endpoint)
    if (
        parsed.scheme != "http"
        or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
        or parsed.path != "/check"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("endpoint must be an HTTP loopback /check URL without credentials or query data")

    try:
        timeout_ms = int(env.get("LITTLE_CANARY_TIMEOUT_MS", str(DEFAULT_TIMEOUT_MS)))
    except ValueError as exc:
        raise ValueError("timeout must be an integer from 100 to 30000 milliseconds") from exc
    if not 100 <= timeout_ms <= MAX_TIMEOUT_MS:
        raise ValueError("timeout must be an integer from 100 to 30000 milliseconds")

    return endpoint, timeout_ms


def _read_json_response(response: Any) -> dict[str, Any]:
    payload = response.read(MAX_RESPONSE_BYTES + 1)
    # A bounded HTTPResponse.read can stop before the declared length.
    remaining = getattr(response, "length", None)
    if isinstance(remaining, int) and remaining > 0:
        raise ValueError("incomplete screening response")
    if len(payload) > MAX_RESPONSE_BYTES:
        raise ValueError("response exceeded 65536 bytes")
    decoded = json.loads(payload)
    if not isinstance(decoded, dict):
        raise ValueError("response was not a JSON object")
    return decoded


# Fixed text for causes the user can act on. Server text is never repeated.
_COVERAGE_HELP = {
    "model_not_found": (
        "the screening model is not installed. Run `ollama pull` with the model name "
        "that `little-canary serve` uses (default qwen2.5:1.5b)"
    ),
    "output_limit": (
        "the screening model's reply was cut off, so the check did not finish"
    ),
}


def _coverage_reasons(verdict: dict[str, Any]) -> list[str]:
    layers = verdict.get("layers")
    reasons = [layer.get("coverage_reason") for layer in layers if isinstance(layer, dict)] if isinstance(layers, list) else []
    return [reason for reason in reasons if isinstance(reason, str)]


def _length_note(verdict: dict[str, Any]) -> str:
    """Say that a long prompt was not checked in full, and whether anything else was found."""
    if "too_long" not in _coverage_reasons(verdict):
        return ""
    advisory = verdict.get("advisory")
    signals = advisory.get("signals") if isinstance(advisory, dict) else None
    stopped = [layer for layer in verdict["layers"] if isinstance(layer, dict) and layer.get("status") == "blocked"]
    more = (
        len(stopped) > 1
        or any("; " in str(layer.get("details")) for layer in stopped)
        or (isinstance(signals, list) and len(signals) > 1)
    )
    note = " Not checked in full: the prompt is too long. Send shorter parts."
    return note + (" There are other findings too." if more else "")


def evaluate(
    hook_input: dict[str, Any],
    env: dict[str, str],
    *,
    opener: Any = DIRECT_OPENER.open,
) -> dict[str, Any]:
    """Return the Claude Code hook JSON object for one UserPromptSubmit event."""
    try:
        failure_mode = _failure_mode(env)
    except ValueError as exc:
        return _failure(f"invalid adapter configuration ({exc})", "allow")
    try:
        endpoint, timeout_ms = _settings(env)
    except ValueError as exc:
        return _failure(f"invalid adapter configuration ({exc})", failure_mode)

    if hook_input.get("hook_event_name") != "UserPromptSubmit":
        return _failure("unexpected hook event", failure_mode)
    prompt = hook_input.get("prompt")
    if not isinstance(prompt, str):
        return _failure("prompt was not a string", failure_mode)
    if not prompt:
        return _failure("the prompt is empty, so there was nothing to check", failure_mode)

    request = Request(
        endpoint,
        data=json.dumps({"text": prompt}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with opener(request, timeout=timeout_ms / 1000) as response:
            verdict = _read_json_response(response)
    except (
        HTTPException,
        RecursionError,
        HTTPError,
        URLError,
        TimeoutError,
        OSError,
        UnicodeError,
        ValueError,
        json.JSONDecodeError,
    ) as exc:
        reason = type(exc).__name__
        # Before Python 3.10 socket.timeout is not a TimeoutError. urllib can wrap either.
        if any(isinstance(e, (TimeoutError, socket.timeout)) for e in (exc, getattr(exc, "reason", None))):
            reason += f", no answer within {timeout_ms} ms (LITTLE_CANARY_TIMEOUT_MS sets the wait)"
        return _failure(reason, failure_mode)

    note = _length_note(verdict)
    safe = verdict.get("safe")
    if safe is False:
        return _block("Little Canary rejected this prompt before Claude Code started the turn." + note)
    if safe is not True:
        return _failure("invalid routing decision. Check the local screening service", failure_mode)
    advisory = verdict.get("advisory")
    flagged = isinstance(advisory, dict) and advisory.get("flagged") is True
    if (
        verdict.get("degraded") is not False
        or verdict.get("canary_status") != "exercised"
        or verdict.get("analysis_status") != "exercised"
    ):
        reason = next(
            (_COVERAGE_HELP[cause] for cause in _coverage_reasons(verdict) if cause in _COVERAGE_HELP),
            "behavioral coverage was not exercised in full",
        )
        if flagged:
            reason += ". Little Canary flagged this prompt"
        if note:
            reason += "." + note.rstrip(".")
        return _failure(f"{reason}. Check the local screening service", failure_mode)

    if flagged:
        return _allow(system_message="Little Canary flagged this prompt but the server's routing policy allowed it." + note)
    return _allow()


def main() -> int:
    raw = sys.stdin.buffer.read(MAX_HOOK_INPUT_BYTES + 1)
    env = dict(os.environ)
    try:
        failure_mode = _failure_mode(env)
    except ValueError as exc:
        result = _failure(f"invalid adapter configuration ({exc})", "allow")
    else:
        if len(raw) > MAX_HOOK_INPUT_BYTES:
            result = _failure("hook input exceeded 1048576 bytes", failure_mode)
        else:
            try:
                hook_input = json.loads(raw)
                if not isinstance(hook_input, dict):
                    raise ValueError("hook input was not a JSON object")
                result = evaluate(hook_input, env)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                result = _failure(str(exc), failure_mode)
    # Claude Code treats non-JSON stdout as model context; always emit exactly one JSON object.
    sys.stdout.write(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
