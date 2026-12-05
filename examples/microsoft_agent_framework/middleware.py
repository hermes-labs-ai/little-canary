"""Opt-in user-text screening on Microsoft Agent Framework's chat middleware."""

from __future__ import annotations

import logging
from asyncio import to_thread
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent_framework import ChatContext, ChatMiddleware

    from little_canary import PipelineVerdict
else:
    # Keep runtime annotation inspection independent of the optional packages.
    ChatContext = ChatMiddleware = PipelineVerdict = Any

logger = logging.getLogger(__name__)

# Coverage states emitted by the pinned Little Canary 0.5.1 pipeline.
CANARY_STATES = frozenset({"exercised", "failed", "disabled", "skipped_after_block"})
ANALYSIS_METHODS = frozenset({"regex", "llm_judge", "none"})
ANALYSIS_STATES = frozenset({"exercised", "failed", "not_applicable"})


def coverage_value(value: str, allowed_values: frozenset[str]) -> str:
    if type(value) is not str or value not in allowed_values:
        raise TypeError("Invalid Little Canary coverage value.")
    return value


def make_screening_middleware(
    check: Callable[[str], PipelineVerdict],
    observe: Callable[[dict[str, str | bool]], None],
    *,
    enabled: bool = True,
    block_on_degraded: bool = False,
) -> ChatMiddleware:
    """Screen user messages before the model call and report bounded coverage fields."""
    try:
        from agent_framework import ChatMiddleware, MiddlewareFailure
    except ModuleNotFoundError as exc:
        if exc.name != "agent_framework":
            raise
        raise RuntimeError("Install agent-framework-core==1.26.0 to use this example.") from None
    from little_canary import PipelineVerdict as ReleasedVerdict
    from little_canary import SecurityAdvisory

    def report(observation: dict[str, str | bool]) -> None:
        try:
            observe(observation)
        except Exception as exc:
            logger.warning("Screening observer raised (%s).", type(exc).__name__)

    class UserTextScreening(ChatMiddleware):
        async def process(
            self, context: ChatContext, call_next: Callable[[], Awaitable[None]]
        ) -> None:
            if not enabled:
                report({"status": "unscreened", "reason": "disabled"})
                await call_next()
                return

            user_messages = [message for message in context.messages if message.role == "user"]
            if not user_messages:
                report({"status": "unscreened", "reason": "no_user_messages"})

            user_text = []
            for message in user_messages:
                has_non_text = any(content.type != "text" for content in message.contents)
                if has_non_text:
                    report({"status": "unscreened", "reason": "non_text_content"})

                text = message.text
                if text.strip():
                    user_text.append(text)
                elif not has_non_text or any(content.type == "text" for content in message.contents):
                    report({"status": "unscreened", "reason": "empty_text"})

            if user_text:
                safe = None
                degraded = False
                screening_available = False
                try:
                    verdict = await to_thread(check, "\n".join(user_text))
                    if not isinstance(verdict, ReleasedVerdict) or type(verdict.safe) is not bool:
                        raise TypeError("Expected a Little Canary PipelineVerdict.")

                    # Keep an established denial even when optional evidence is malformed.
                    safe = verdict.safe
                    if type(verdict.degraded) is not bool:
                        raise TypeError("Invalid Little Canary degraded flag.")
                    degraded = verdict.degraded
                    advisory = verdict.advisory
                    if advisory is not None and (
                        not isinstance(advisory, SecurityAdvisory) or type(advisory.flagged) is not bool
                    ):
                        raise TypeError("Invalid Little Canary advisory.")

                    observation = {
                        "status": "checked",
                        "safe": safe,
                        "degraded": degraded,
                        "canary_status": coverage_value(verdict.canary_status, CANARY_STATES),
                        "analysis_method": coverage_value(verdict.analysis_method, ANALYSIS_METHODS),
                        "analysis_status": coverage_value(verdict.analysis_status, ANALYSIS_STATES),
                        "advisory_flagged": advisory is not None and advisory.flagged,
                    }
                except Exception as exc:
                    logger.warning("Little Canary checker raised (%s).", type(exc).__name__)
                    report({"status": "unscreened", "reason": "checker_error"})
                else:
                    screening_available = True
                    report(observation)

                if safe is False:
                    raise MiddlewareFailure("User text blocked by Little Canary.")
                if block_on_degraded and not screening_available:
                    raise MiddlewareFailure("User text screening unavailable.")
                if block_on_degraded and degraded:
                    raise MiddlewareFailure("User text screening degraded.")

            await call_next()

    return UserTextScreening()
