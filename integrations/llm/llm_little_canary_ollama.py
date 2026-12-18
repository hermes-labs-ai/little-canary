"""Loopback transport for the released Little Canary pipeline."""

import json
import time
from contextlib import closing
from http.client import HTTPConnection, HTTPException

from little_canary import CanaryProbe, CanaryResult

SUPPORTED_OLLAMA_VERSION = "0.40.22"


def _supports_context_controls(connection: HTTPConnection) -> bool:
    connection.request("GET", "/api/version")
    with closing(connection.getresponse()) as response:
        if response.status != 200:
            return False
        try:
            payload = json.load(response)
        except ValueError:
            return False
    return isinstance(payload, dict) and payload.get("version") == SUPPORTED_OLLAMA_VERSION


class LoopbackOllamaProbe(CanaryProbe):
    """Send one request directly to the selected local Ollama port."""

    def __init__(self, model: str, port: int) -> None:
        super().__init__(model=model, ollama_url=f"http://127.0.0.1:{port}")
        self._port = port

    def test(self, user_input: str) -> CanaryResult:
        started = time.monotonic()
        try:
            text, failure = self._chat(user_input)
        except TimeoutError:
            text, failure = "", "timeout"
        except OSError:
            text, failure = "", "unavailable"
        except HTTPException:
            text, failure = "", "invalid_response"
        return CanaryResult(
            response=text,
            latency=time.monotonic() - started,
            model=self.model,
            system_prompt=self.system_prompt,
            user_input=user_input,
            success=failure is None,
            failure_code=failure,
        )

    def _chat(self, user_input: str) -> tuple[str, str | None]:
        model = self.model.strip()
        if not model.lower().endswith(":local"):
            model += ":local"
        body = json.dumps(
            {
                "model": model,
                "runner": "ggml",
                "messages": [
                    {"role": "system", "content": self.system_prompt},
                    {"role": "user", "content": user_input},
                ],
                "stream": False,
                "think": False,
                "truncate": False,
                "shift": False,
                "options": {
                    "num_predict": self.max_tokens,
                    "temperature": self.temperature,
                    "seed": self.seed,
                },
            }
        ).encode()
        # HTTPConnection connects directly and returns redirects as responses.
        with closing(HTTPConnection("127.0.0.1", self._port, timeout=self.timeout)) as connection:
            if not _supports_context_controls(connection):
                return "", "unverified_backend"
            connection.request("POST", "/api/chat", body, {"Content-Type": "application/json"})
            with closing(connection.getresponse()) as response:
                if 300 <= response.status < 400:
                    return "", "redirect"
                if response.status != 200:
                    return "", "http_error"
                try:
                    payload = json.load(response)
                except ValueError:
                    return "", "invalid_response"

        if not isinstance(payload, dict):
            return "", "invalid_response"
        reason = payload.get("done_reason")
        if payload.get("done") is not True or reason != "stop":
            return "", "output_limit" if reason == "length" else "incomplete_response"
        message = payload.get("message")
        text = message.get("content") if isinstance(message, dict) else None
        if not isinstance(text, str) or not text.strip():
            return "", "empty_response"
        return text, None
