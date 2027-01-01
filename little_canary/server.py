"""
little_canary.server — Persistent HTTP server for Little Canary

Keeps the SecurityPipeline warm in memory behind a local HTTP adapter. Runtime
latency depends on the selected model, endpoint, and host; no fixed latency is
asserted.

Endpoints:
    GET  /health  — Pipeline health check (canary availability, mode)
    POST /check   — Analyze text for prompt injection
                    Body: {"text": "..."}
                    Optional header: X-Little-Canary-Wait-Ms, how long the client waits
                    Response: serialized PipelineVerdict with coverage state

Usage:
    from little_canary.server import run_server
    run_server(port=18421, mode="advisory", canary_model="qwen2.5:1.5b")
"""

from __future__ import annotations

import json
import logging
import re
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from typing import Any

from .cli import DEFAULT_CANARY_TIMEOUT
from .decision_probe import (
    DECISION_LONG_TIMEOUT,
    DECISION_MAX_INPUT_LENGTH,
    DECISION_PIECE_LENGTH,
    DECISION_TIMEOUT,
    DecisionProbe,
    resolve_probe,
)
from .pipeline import REPLY_MAX_INPUT_LENGTH, SecurityPipeline

logger = logging.getLogger("little_canary.server")

# Module-level reference so the handler class can access it.
_pipeline: SecurityPipeline | None = None

# Most seconds one long text may take, however long its client waits. None with the reply probe.
_long_text_limit: float | None = None

#: A client may say how many milliseconds it waits for the answer.
WAIT_HEADER = "X-Little-Canary-Wait-Ms"
#: Seconds kept back so the answer can reach the client before it stops waiting.
_WAIT_MARGIN = 0.5

# Bound request bodies before allocating or parsing them. This limit covers the
# JSON envelope; the structural filter retains its separate text-length policy.
MAX_REQUEST_BYTES = 64 * 1024


def _limit_for_wait(declared_wait: str) -> float | None:
    """Seconds for a long text or a pending structural stop. None with the reply probe.

    A client that gets no answer in time usually continues. Such a text must then
    already have been stopped, so the limit never exceeds the wait. A client that
    declares no wait may stop waiting after 3 seconds.
    """
    if _long_text_limit is None:
        return None
    if not re.fullmatch(r"[0-9]{1,9}", declared_wait):
        return min(_long_text_limit, DECISION_TIMEOUT)
    return min(_long_text_limit, max(0.0, int(declared_wait) / 1000 - _WAIT_MARGIN))


class _CanaryHandler(BaseHTTPRequestHandler):
    """HTTP request handler for the canary detection server."""

    def log_message(self, fmt, *args):
        # Suppress default stderr logging; we use the stdlib logger instead.
        pass

    # -- GET /health --------------------------------------------------------

    def do_GET(self):
        if self.path == "/health":
            health = (
                _pipeline.health_check()
                if _pipeline
                else {
                    "status": "degraded",
                    "ready": False,
                    "degraded": True,
                    "error": "not initialized",
                }
            )
            self._json_response(200, health)
        else:
            self.send_response(404)
            self.end_headers()

    # -- POST /check --------------------------------------------------------

    def do_POST(self):
        if self.path != "/check":
            self.send_response(404)
            self.end_headers()
            return

        content_type = self.headers.get_content_type()
        if content_type != "application/json":
            self._json_response(415, {"error": "content type must be application/json"})
            return

        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            self._json_response(411, {"error": "content length required"})
            return

        try:
            length = int(raw_length)
        except (TypeError, ValueError):
            self._json_response(400, {"error": "invalid content length"})
            return

        if length <= 0:
            self._json_response(400, {"error": "request body must not be empty"})
            return
        if length > MAX_REQUEST_BYTES:
            self._json_response(
                413,
                {"error": "request body too large", "max_request_bytes": MAX_REQUEST_BYTES},
            )
            return

        try:
            raw_body = self.rfile.read(length)
            body = json.loads(raw_body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json_response(400, {"error": "malformed JSON"})
            return

        if not isinstance(body, dict):
            self._json_response(400, {"error": "request body must be a JSON object"})
            return
        if "text" not in body:
            self._json_response(400, {"error": "text is required"})
            return

        text = body["text"]
        if not isinstance(text, str):
            self._json_response(400, {"error": "text must be a string"})
            return
        if text == "":
            self._json_response(400, {"error": "text must not be empty"})
            return
        if _pipeline is None:
            self._json_response(503, {"error": "pipeline unavailable"})
            return

        try:
            limit = _limit_for_wait(self.headers.get(WAIT_HEADER, ""))
            if limit is None:
                verdict = _pipeline.check(text)
            elif len(text) > DECISION_PIECE_LENGTH:
                verdict = _pipeline.check(text, timeout=limit)
            else:
                verdict = _pipeline.check(text, stop_timeout=limit)
        except Exception as exc:
            logger.error("Pipeline check failed (%s)", type(exc).__name__)
            self._json_response(503, {"error": "pipeline check failed"})
            return

        self._json_response(200, verdict.to_dict())

    # -- helpers ------------------------------------------------------------

    def _json_response(self, code: int, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


def create_server(
    port: int = 18421,
    mode: str = "advisory",
    canary_model: str = "qwen2.5:1.5b",
    ollama_url: str = "http://127.0.0.1:11434",
    canary_timeout: float | None = None,
    probe: str = "auto",
    read_long_text: bool = False,
) -> HTTPServer:
    """Create and return an HTTPServer (without starting it).

    Useful for tests that need to control the server lifecycle.
    """
    global _long_text_limit, _pipeline

    probe = resolve_probe(probe, canary_model)
    if read_long_text and probe != "decision":
        raise ValueError("read_long_text needs the decision probe")
    _long_text_limit = None
    if probe == "decision":
        _long_text_limit = DECISION_LONG_TIMEOUT if canary_timeout is None else canary_timeout
    if canary_timeout is None:
        canary_timeout = DECISION_TIMEOUT if probe == "decision" else DEFAULT_CANARY_TIMEOUT

    _pipeline = SecurityPipeline(
        canary_model=canary_model,
        ollama_url=ollama_url,
        mode=mode,
        canary_timeout=canary_timeout,
        probe=probe,
        max_input_length=DECISION_MAX_INPUT_LENGTH if read_long_text else REPLY_MAX_INPUT_LENGTH,
    )
    if isinstance(_pipeline.canary_probe, DecisionProbe):
        _pipeline.canary_probe.reload_after_timeout = True
        # A message that needs no model must not queue behind one that does.
        return ThreadingHTTPServer(("127.0.0.1", port), _CanaryHandler)
    return HTTPServer(("127.0.0.1", port), _CanaryHandler)


def run_server(
    port: int = 18421,
    mode: str = "advisory",
    canary_model: str = "qwen2.5:1.5b",
    ollama_url: str = "http://127.0.0.1:11434",
    canary_timeout: float | None = None,
    probe: str = "auto",
    read_long_text: bool = False,
) -> None:
    """Start the Little Canary HTTP detection server (blocking).

    Parameters
    ----------
    port : int
        TCP port to bind on localhost (default 18421).
    mode : str
        Pipeline mode — ``block``, ``advisory``, or ``full``.
    canary_model : str
        Ollama model tag for the sacrificial canary probe.
    ollama_url : str
        Explicit Ollama origin (loopback by default).
    canary_timeout : float
        Seconds allowed for one canary check. By default 2.5 for the decision
        probe and DEFAULT_CANARY_TIMEOUT for the reply probe. A text over
        4,000 characters gets up to this value, or up to 10 without one, when the
        client declares its wait in ``X-Little-Canary-Wait-Ms``. It never gets more
        than that wait less half a second, or 2.5 seconds without a declared wait.
        The same cap applies to a short text with a pending structural stop.
    probe : str
        ``decision``, ``reply`` or ``auto``. ``auto`` uses the decision probe for
        qwen2.5:1.5b and the reply probe for every other model.
    read_long_text : bool
        Accept text up to 32,000 characters instead of 4,000. Longer text is stopped
        for its length in block and full mode. In advisory mode it is flagged and
        still read. Needs the decision probe.
    """
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    server = create_server(
        port=port,
        mode=mode,
        canary_model=canary_model,
        ollama_url=ollama_url,
        canary_timeout=canary_timeout,
        probe=probe,
        read_long_text=read_long_text,
    )

    try:
        assert _pipeline is not None
        if isinstance(_pipeline.canary_probe, DecisionProbe):
            _pipeline.canary_probe.load_in_background()
            if _pipeline.canary_probe.timeout >= 3:
                logger.warning(
                    "One check of a short text may take %g s. Clients that wait 3 s will continue without an answer.",
                    _pipeline.canary_probe.timeout,
                )
        health = _pipeline.health_check()
        logger.info("🐤 Little Canary server starting...")
        logger.info("   Mode: %s", mode)
        logger.info("   Model: %s", canary_model)
        logger.info("   Probe: %s", _pipeline.probe)
        logger.info("   Ollama: %s", health.get("endpoint_origin", "invalid"))
        logger.info("   Available: %s", health.get("canary_available", "unknown"))
        logger.info("   Port: %s", port)
        if health.get("ready"):
            logger.info("🐤 Canary server ready on http://127.0.0.1:%d", port)
        else:
            logger.warning(
                "🐤 Canary server listening — DEGRADED on http://127.0.0.1:%d",
                port,
            )

        try:
            server.serve_forever()
        except KeyboardInterrupt:
            logger.info("🐤 Shutting down...")
            server.shutdown()
    except BaseException as exc:
        try:
            server.server_close()
        except BaseException as close_error:
            raise exc from close_error
        raise
    else:
        server.server_close()
