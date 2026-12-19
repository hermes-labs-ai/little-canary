"""Local, text-free decisions for bounded fields of untrusted external content."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from .structural_filter import StructuralFilter

SCHEMA = "little-canary-external/v1"
MAX_CHARS = 4000


@dataclass(frozen=True)
class ExternalVerdict:
    """A structural observation. The host decides whether to use the original field."""

    state: Literal["structural_only", "block", "degraded"]
    coverage: Literal["structural", "none"]
    reason: Literal["no_match", "signal", "invalid_text", "too_long", "check_failed"]

    def to_dict(self) -> dict[str, str]:
        return {"schema": SCHEMA, "state": self.state, "coverage": self.coverage, "reason": self.reason}


class ExternalScreener:
    """Screen one selected field at a time, without a backend, audit log or I/O.

    Reuse an instance across fields. A structural_only decision means the
    filter found no match. There is no behavioral check or trust decision.
    """

    def __init__(self) -> None:
        self._filter = StructuralFilter(max_input_length=MAX_CHARS)

    def screen(self, text: str) -> ExternalVerdict:
        """Check a whole, nonempty UTF-8 encodable string or report missing coverage."""
        # Accept plain strings only. Avoid implicit conversion and overridden
        # length/encoding methods, and bound work before allocating UTF-8 bytes.
        if type(text) is not str or not text:
            return ExternalVerdict("degraded", "none", "invalid_text")
        if len(text) > MAX_CHARS:
            return ExternalVerdict("degraded", "none", "too_long")
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:
            return ExternalVerdict("degraded", "none", "invalid_text")

        try:
            result = self._filter.check(text)
            if result.blocked is True:
                return ExternalVerdict("block", "structural", "signal")
            if result.blocked is False and result.reasons == [] and result.input_sanitized == text:
                return ExternalVerdict("structural_only", "structural", "no_match")
        except Exception:
            # Diagnostic values may include the original text. Neither log them
            # nor attach an exception to the result. Process interrupts propagate.
            pass
        return ExternalVerdict("degraded", "none", "check_failed")
