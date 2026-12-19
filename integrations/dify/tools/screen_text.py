from collections.abc import Generator
from typing import Any

from dify_plugin import Tool
from dify_plugin.entities.tool import ToolInvokeMessage

from little_canary import StructuralFilter

MAX_TEXT_LENGTH = 4000
STRUCTURAL_FILTER = StructuralFilter(max_input_length=MAX_TEXT_LENGTH)


class ScreenTextTool(Tool):
    def _invoke(self, tool_parameters: dict[str, Any]) -> Generator[ToolInvokeMessage, None, None]:
        text = tool_parameters.get("text")
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Provide a non-empty text value.")

        if len(text) > MAX_TEXT_LENGTH:
            blocked = True
            reasons = [f"Input exceeds maximum length ({len(text)} > {MAX_TEXT_LENGTH})"]
        else:
            result = STRUCTURAL_FILTER.check(text)
            blocked = result.blocked
            reasons = result.reasons

        yield self.create_variable_message("blocked", blocked)
        yield self.create_variable_message("reasons", reasons)
