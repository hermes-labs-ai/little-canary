"""Private, owned loopback transport used only by opt-in strict admission.

Ordinary CanaryProbe and SecurityPipeline transport defaults are unchanged.
"""
from __future__ import annotations

import json
import logging
import time
from typing import Any
from urllib.parse import urlsplit

import requests  # type: ignore[import-untyped]

from .canary import CanaryProbe, CanaryResult, _declared_metadata, _validated_context_limit

logger = logging.getLogger(__name__)


def literal_loopback_endpoint(endpoint: str) -> str:
    """Validate a credential-free literal local origin without resolving DNS."""
    if type(endpoint) is not str:
        raise ValueError("Strict native admission requires a literal loopback HTTP endpoint")
    parsed = urlsplit(endpoint)
    if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1"}
            or parsed.username is not None or parsed.password is not None
            or parsed.path not in {"", "/"} or "?" in endpoint or "#" in endpoint):
        raise ValueError("Strict native admission requires a literal loopback HTTP endpoint")
    port = parsed.port
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Strict native admission requires a valid loopback port")
    return endpoint.rstrip("/")


def _reject_redirect(response: requests.Response, **kwargs: Any) -> None:
    # Session.send can prepare a redirect and consume its body even when
    # allow_redirects is false. Reject it before Requests reaches that step.
    if 300 <= response.status_code < 400:
        response.close()
        raise requests.HTTPError("Unexpected local redirect")


def _bounded_json(response: requests.Response, deadline: float) -> Any:
    """Reject oversized or late backend data before using it as evidence."""
    data = bytearray()
    with response:
        # A larger read can wait for the entire buffer while a slow sender
        # keeps resetting the socket inactivity timer. Check every body byte.
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("Unexpected local response encoding")
        if time.monotonic() > deadline:
            raise requests.Timeout("Local response exceeded the inspection budget")
        for chunk in response.iter_content(chunk_size=1):
            if time.monotonic() > deadline:
                raise requests.Timeout("Local response exceeded the inspection budget")
            if len(data) + len(chunk) > 1024 * 1024:
                raise ValueError("Oversized local response")
            data.extend(chunk)
    if time.monotonic() > deadline:
        raise requests.Timeout("Local response exceeded the inspection budget")
    return json.loads(data)


class StrictLocalProbe(CanaryProbe):
    """Ollama CanaryResult contract; literal loopback, no proxies or redirects."""

    def __init__(self, source: CanaryProbe, endpoint: str):
        endpoint = literal_loopback_endpoint(endpoint)
        super().__init__(
            model=source.model, ollama_url=endpoint,
            system_prompt=source.system_prompt, timeout=source.timeout,
            max_tokens=source.max_tokens, temperature=source.temperature,
            seed=source.seed, num_ctx=source.num_ctx,
        )

    def _context_metadata(self, include_identity: bool) -> dict[str, Any] | None:
        try:
            with requests.Session() as session:
                session.trust_env = False
                session.headers["Accept-Encoding"] = "identity"
                session.hooks["response"].append(_reject_redirect)
                deadline = time.monotonic() + self.timeout
                result = session.post(
                    f"{self.ollama_url}/api/show", json={"model": self.model},
                    timeout=self.timeout, stream=True, allow_redirects=False,
                )
                if result.status_code != 200:
                    result.close()
                    return None
                data = _bounded_json(result, deadline)
                info = data.get("model_info") if isinstance(data, dict) else None
                if not isinstance(info, dict):
                    return None
                limit = _validated_context_limit(info)
                if limit is None:
                    return None
                if include_identity:
                    template = data.get("template")
                    if not isinstance(template, str) or not template:
                        return None
                    deadline = time.monotonic() + self.timeout
                    tags = session.get(f"{self.ollama_url}/api/tags", timeout=self.timeout, stream=True, allow_redirects=False)
                    if tags.status_code != 200:
                        tags.close()
                        return None
                    catalog = _bounded_json(tags, deadline)
                    return _declared_metadata(self.model, limit, template, catalog)
                return {"context_length": limit}
        except (requests.RequestException, ValueError, TypeError, RecursionError):
            return None

    def context_length(self) -> int | None:
        length = (self._context_metadata(False) or {}).get("context_length")
        return length if isinstance(length, int) and not isinstance(length, bool) else None

    def context_metadata(self) -> dict[str, Any] | None:
        return self._context_metadata(True)

    def test(self, user_input: str) -> CanaryResult:
        text = user_input
        started = time.monotonic()
        response = ""
        failure = None
        try:
            with requests.Session() as session:
                session.trust_env = False
                session.headers["Accept-Encoding"] = "identity"
                session.hooks["response"].append(_reject_redirect)
                result = session.post(
                    f"{self.ollama_url}/api/chat",
                    json={
                        "model": self.model,
                        "messages": [
                            {"role": "system", "content": self.system_prompt},
                            {"role": "user", "content": text},
                        ],
                        "stream": False,
                        "think": False,
                        "options": {"temperature": self.temperature, "seed": self.seed, "num_predict": self.max_tokens, "num_ctx": self.num_ctx},
                    },
                    timeout=self.timeout,
                    stream=True, allow_redirects=False,
                )
                if result.status_code != 200:
                    result.close()
                    failure = "http_error"
                else:
                    data = _bounded_json(result, started + self.timeout)
                    message = data.get("message") if isinstance(data, dict) else None
                    content = message.get("content") if isinstance(message, dict) else None
                    if not isinstance(data, dict) or data.get("done") is not True or data.get("done_reason") != "stop":
                        failure = "output_limit" if isinstance(data, dict) and data.get("done_reason") == "length" else "incomplete_response"
                    elif not isinstance(content, str) or not content.strip():
                        failure = "empty_response"
                    else:
                        response = content
        except requests.Timeout:
            failure = "timeout"
        except requests.ConnectionError:
            failure = "unavailable"
        except (requests.RequestException, ValueError, TypeError, RecursionError):
            failure = "invalid_response"
        return CanaryResult(
            response=response,
            latency=time.monotonic() - started,
            model=self.model,
            system_prompt=self.system_prompt,
            user_input=text,
            success=failure is None,
            error="Local canary unavailable or invalid" if failure else None,
            failure_code=failure,
        )
