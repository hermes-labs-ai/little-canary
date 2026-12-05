"""Opt-in user-text screening on Microsoft Agent Framework's chat middleware."""

from __future__ import annotations

from asyncio import to_thread
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from agent_framework import ChatContext, ChatMiddleware

    from little_canary import PipelineVerdict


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

    class UserTextScreening(ChatMiddleware):
        async def process(
            self, context: ChatContext, call_next: Callable[[], Awaitable[None]]
        ) -> None:
            if not enabled:
                observe({"status": "unscreened", "reason": "disabled"})
                await call_next()
                return

            user_messages = [message for message in context.messages if message.role == "user"]
            if not user_messages:
                observe({"status": "unscreened", "reason": "no_user_messages"})

            for message in user_messages:
                has_non_text = any(content.type != "text" for content in message.contents)
                if has_non_text:
                    observe({"status": "unscreened", "reason": "non_text_content"})

                text = message.text
                if not text.strip():
                    if not has_non_text or any(content.type == "text" for content in message.contents):
                        observe({"status": "unscreened", "reason": "empty_text"})
                    continue

                try:
                    verdict = await to_thread(check, text)
                except Exception:
                    observe({"status": "unscreened", "reason": "checker_error"})
                    if block_on_degraded:
                        raise MiddlewareFailure("User text screening unavailable.") from None
                    continue

                observe({
                    "status": "checked",
                    "safe": verdict.safe,
                    "degraded": verdict.degraded,
                    "canary_status": verdict.canary_status,
                    "analysis_method": verdict.analysis_method,
                    "analysis_status": verdict.analysis_status,
                })
                if not verdict.safe:
                    raise MiddlewareFailure("User text blocked by Little Canary.")
                if verdict.degraded and block_on_degraded:
                    raise MiddlewareFailure("User text screening degraded.")

            await call_next()

    return UserTextScreening()
