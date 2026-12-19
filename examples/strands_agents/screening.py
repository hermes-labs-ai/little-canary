"""Opt-in screening of a named Strands tool's final text result."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable

from strands.hooks import AfterToolCallEvent
from strands.types.tools import ToolResult

from little_canary import PipelineVerdict

LOGGER = logging.getLogger(__name__)
MAX_TEXT_BYTES = 4_000
WITHHELD = "Tool result withheld by the application's screening policy."


def _bounded_text(result: ToolResult) -> str | None:
    content = result.get("content")
    if result.get("status") != "success" or not isinstance(content, list) or len(content) != 1:
        return None
    block = content[0]
    if not isinstance(block, dict) or block.keys() != {"text"}:
        return None
    text = block["text"]
    if not isinstance(text, str) or len(text) > MAX_TEXT_BYTES or not text.strip():
        return None
    try:
        return text if len(text.encode("utf-8")) <= MAX_TEXT_BYTES else None
    except UnicodeEncodeError:
        return None


def _route(verdict: PipelineVerdict) -> str:
    if not isinstance(verdict, PipelineVerdict):
        raise TypeError("Expected a Little Canary PipelineVerdict.")
    if verdict.safe is False or (verdict.advisory is not None and verdict.advisory.flagged):
        return "restricted"
    # A missing instance field would otherwise inherit the dataclass default False.
    if vars(verdict).get("degraded") is not False:
        return "analysis_unavailable"
    if verdict.canary_status == "failed" or verdict.analysis_status == "failed":
        return "analysis_unavailable"
    if verdict.safe is True and verdict.canary_status == "exercised" and verdict.analysis_status == "exercised":
        return "allowed"
    return "incomplete_coverage"


def screen_tool_result(
    tool_name: str, check: Callable[[str], PipelineVerdict]
) -> Callable[[AfterToolCallEvent], Awaitable[None]]:
    """Return an async result hook. Register it only on agents that opt in."""

    async def screen(event: AfterToolCallEvent) -> None:
        # A BeforeToolCallEvent hook can select a different tool for this request.
        selected = event.selected_tool
        name = selected.tool_name if selected is not None else event.tool_use["name"]
        if name != tool_name:
            return

        text = _bounded_text(event.result)
        if text is None:
            outcome = "incomplete_coverage"
        else:
            try:
                outcome = _route(await asyncio.to_thread(check, text))
            except Exception:
                outcome = "analysis_unavailable"

        if outcome != "allowed":
            event.result = {
                "toolUseId": event.tool_use["toolUseId"],
                "status": "error",
                "content": [{"text": WITHHELD}],
            }
        LOGGER.info("Tool result screening outcome=%s", outcome)

    return screen
