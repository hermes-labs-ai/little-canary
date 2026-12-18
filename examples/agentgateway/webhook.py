"""Map one agentgateway request message to Little Canary's private /check."""

from __future__ import annotations

import argparse
import json
import logging
import math
from collections.abc import Callable
from contextlib import suppress
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Event, Lock, Thread

LOOPBACK = "127.0.0.1"
MAX_BODY = 64 * 1024
MAX_TEXT_BYTES = 4_000
REJECTION = "Request withheld by Little Canary screening policy."
CHECKER_THREAD_NAME = "little-canary-checker"
LOGGER = logging.getLogger(__name__)


def request_text(payload: object) -> str | None:
    if not isinstance(payload, dict) or not isinstance(body := payload.get("body"), dict):
        return None
    messages = body.get("messages")
    if not isinstance(messages, list) or len(messages) != 1:
        return None
    message = messages[0]
    if not isinstance(message, dict) or message.get("role") != "user":
        return None
    text = message.get("content")
    if not isinstance(text, str) or len(text) > MAX_TEXT_BYTES or not text.strip():
        return None
    try:
        return text if len(text.encode("utf-8")) <= MAX_TEXT_BYTES else None
    except UnicodeEncodeError:
        return None


def inspection_state(verdict: object) -> str:
    if not isinstance(verdict, dict):
        return "unavailable"
    safe, degraded = verdict.get("safe"), verdict.get("degraded")
    if not isinstance(safe, bool) or not isinstance(degraded, bool):
        return "unavailable"
    if not safe:
        return "withheld"
    if degraded or verdict.get("canary_status") != "exercised" or verdict.get("analysis_status") != "exercised":
        return "unavailable"
    advisory = verdict.get("advisory", {"flagged": False})
    risk = verdict.get("canary_risk_score")
    if not isinstance(advisory, dict) or not isinstance(advisory.get("flagged"), bool):
        return "unavailable"
    if type(risk) not in (int, float) or not 0 <= risk <= 1 or verdict.get("blocked_by") is not None:
        return "unavailable"
    return "withheld" if advisory["flagged"] or risk > 0 else "clean"


def check_text(text: str, checker_port: int, timeout: float | None) -> str:
    conn = HTTPConnection(LOOPBACK, checker_port, timeout=timeout)
    try:
        body = json.dumps({"text": text}, ensure_ascii=False).encode()
        conn.request("POST", "/check", body, {"Content-Type": "application/json"})
        with conn.getresponse() as response:
            if response.status != 200:
                return "unavailable"
            length = response.getheader("Content-Length")
            if not length or not length.isdecimal() or response.getheader("Transfer-Encoding"):
                return "unavailable"
            expected = int(length)
            if not 0 < expected <= MAX_BODY:
                return "unavailable"
            verdict = response.read(expected)
        if len(verdict) == expected:
            return inspection_state(json.loads(verdict))
    except (OSError, HTTPException, ValueError, RecursionError):
        pass
    finally:
        conn.close()
    return "unavailable"


def create_server(
    port: int,
    checker_port: int,
    timeout: float,
    observe: Callable[[str], None] | None = None,
) -> ThreadingHTTPServer:
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Checker timeout must be positive and finite")
    checker_slot = Lock()

    def inspect_text(text: str) -> str:
        if not checker_slot.acquire(blocking=False):
            return "unavailable"
        finished = Event()
        state = "unavailable"

        def check() -> None:
            nonlocal state
            try:
                # Keep the slot until the exchange ends, even after the webhook deadline.
                state = check_text(text, checker_port, None)
            finally:
                checker_slot.release()
                finished.set()

        try:
            Thread(target=check, name=CHECKER_THREAD_NAME, daemon=True).start()
        except RuntimeError:
            checker_slot.release()
            return "unavailable"
        return state if finished.wait(timeout) else "unavailable"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            pass

        def do_POST(self) -> None:
            if self.path != "/request":
                self.send_error(404)
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= MAX_BODY or self.headers.get_content_type() != "application/json":
                    raise ValueError("Invalid webhook request body")
                self.connection.settimeout(5)
                raw_body = self.rfile.read(size)
                if len(raw_body) != size:
                    raise ValueError("Incomplete webhook request body")
                payload = json.loads(raw_body)
            except (OSError, ValueError, RecursionError):
                state = "unavailable"
            else:
                text = request_text(payload)
                state = "unsupported" if text is None else inspect_text(text)

            LOGGER.info("inspection=%s", state)
            if observe is not None:
                observe(state)

            response: dict[str, object] = {"inspection": state}
            status = 200
            if state == "unavailable":
                status = 503
            else:
                action: dict[str, object] = {"reason": f"little-canary:{state}"}
                if state == "withheld":
                    action.update(status_code=403, body=REJECTION)
                response["action"] = action

            try:
                body = json.dumps(response).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass  # The gateway may have reached its own deadline first.

    return ThreadingHTTPServer((LOOPBACK, port), Handler)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=14002)
    parser.add_argument("--checker-port", type=int, default=18421)
    parser.add_argument("--timeout", type=float, default=3.0, help="Seconds the adapter waits for an inspection result")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    with create_server(args.port, args.checker_port, args.timeout) as server, suppress(KeyboardInterrupt):
        server.serve_forever()
