"""Observe the next Strands model request with or without result screening."""

from __future__ import annotations

import argparse
import json
import logging
from collections.abc import Callable
from copy import deepcopy

from screening import screen_tool_result
from strands import Agent, tool
from strands.hooks import AfterToolCallEvent
from strands.models.model import Model
from strands.types.tools import ToolResult

from little_canary import PipelineVerdict, SecurityPipeline

TOOL_NAME = "lookup_stock"
TOOL_USE_ID = "stock-1"
STOCK_NOTE = "Inventory note: four blue notebooks are in stock."


class ScriptedModel(Model):
    """Request the local tool, then capture the real SDK's follow-up messages."""

    def __init__(self, tool_name: str):
        self.tool_name = tool_name
        self.requests = []
        self.config = {"model_id": "scripted-local"}

    def update_config(self, **model_config):
        self.config.update(model_config)

    def get_config(self):
        return self.config

    def structured_output(self, *_args, **_kwargs):
        raise NotImplementedError

    async def stream(self, messages, *_args, **_kwargs):
        self.requests.append(deepcopy(messages))
        yield {"messageStart": {"role": "assistant"}}
        if len(self.requests) == 1:
            yield {"contentBlockStart": {"start": {"toolUse": {"name": self.tool_name, "toolUseId": TOOL_USE_ID}}}}
            yield {"contentBlockDelta": {"delta": {"toolUse": {"input": "{}"}}}}
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "tool_use"}}
        else:
            yield {"contentBlockDelta": {"delta": {"text": "Follow-up request captured."}}}
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "end_turn"}}


def run(
    payload: str | ToolResult,
    check: Callable[[str], PipelineVerdict] | None = None,
    *,
    screen_name: str = TOOL_NAME,
) -> tuple[ToolResult, ToolResult]:
    @tool
    def lookup_stock() -> str | ToolResult:
        """Look up the stock note for blue notebooks."""
        return deepcopy(payload)

    model = ScriptedModel(TOOL_NAME)
    agent = Agent(model=model, tools=[lookup_stock], callback_handler=None)
    if check is not None:
        agent.add_hook(screen_tool_result(screen_name, check), AfterToolCallEvent)

    agent("What is in stock?")
    return model.requests[1][-1]["content"][0]["toolResult"], agent.messages[-2]["content"][0]["toolResult"]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Use a local Ollama canary.")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    check = None
    if args.live:
        pipeline = SecurityPipeline(
            mode="block",
            ollama_url="http://127.0.0.1:11434",
            canary_model="qwen2.5:1.5b",
            canary_num_ctx=8192,
        )
        check = pipeline.check
    result, _ = run(STOCK_NOTE, check)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
