"""Register a Little Canary command hook on an OpenHands SDK conversation."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from openhands.sdk import Event
    from openhands.sdk.hooks import HookConfig


MAX_PROMPT_BYTES = 4_000
MAX_EVENT_BYTES = 64 * 1024
CHECK_TIMEOUT = 8
CANARY_TIMEOUT = 5
CLI_EXITS = {"pass": 0, "block": 1, "flag": 1, "degraded": 2, "unexercised": 2}
HOOK_EXITS = {"pass": 0, "flag": 0, "unsupported": 0, "unavailable": 1, "degraded": 1, "unexercised": 1, "block": 2}


def _diagnostic(inspection: str, *, blocked: bool = False) -> str:
    routing = "veto" if blocked else "allow"
    return f"Little Canary: inspection={inspection} routing={routing}"


def screening_diagnostic(event: Event) -> str | None:
    """Report a known inspection status or an SDK hook failure without raw event data."""
    from openhands.sdk import HookExecutionEvent

    if not isinstance(event, HookExecutionEvent) or event.hook_event_type != "UserPromptSubmit":
        return None
    for inspection, exit_code in HOOK_EXITS.items():
        blocked = exit_code == 2
        message = _diagnostic(inspection, blocked=blocked)
        if event.exit_code == exit_code and event.blocked == blocked and event.stderr.strip() == message:
            return message
    if not event.success or event.blocked or event.error:
        return _diagnostic("unavailable", blocked=event.blocked)
    return None


def screening_hook(*, ollama_port: int = 11434, canary_model: str = "qwen2.5:1.5b") -> HookConfig:
    """Build the synchronous opt-in UserPromptSubmit hook configuration."""
    from openhands.sdk.hooks import HookConfig, HookDefinition, HookMatcher

    if not 1 <= ollama_port <= 65535:
        raise ValueError("Ollama port must be between 1 and 65535.")
    command = shlex.join([
        sys.executable, "-I", str(Path(__file__).resolve()),
        f"--ollama-port={ollama_port}", f"--canary-model={canary_model}",
    ])
    return HookConfig(user_prompt_submit=[
        HookMatcher(hooks=[HookDefinition(command=command, timeout=CHECK_TIMEOUT + 3)]),
    ])


def read_prompt(raw: bytes) -> str | None:
    if len(raw) > MAX_EVENT_BYTES:
        return None
    try:
        event = json.loads(raw.decode("utf-8"))
        if not isinstance(event, dict) or event.get("event_type") != "UserPromptSubmit":
            return None
        text = event.get("message")
        if isinstance(text, str) and text.strip() and len(text.encode("utf-8")) <= MAX_PROMPT_BYTES:
            return text
    except (ValueError, RecursionError):
        return None
    return None


def inspect_prompt(text: str, *, ollama_port: int, canary_model: str) -> str:
    # Use the released console script from the same environment as this hook.
    checker = Path(sys.executable).with_name("little-canary")
    command = [
        str(checker), "screen", "-", "--mode", "block", "--max-items", "1",
        "--max-item-bytes", str(MAX_PROMPT_BYTES), "--timeout", str(CANARY_TIMEOUT),
        "--ollama-url", f"http://127.0.0.1:{ollama_port}", f"--canary-model={canary_model}",
    ]
    try:
        result = subprocess.run(
            command,
            input=(json.dumps(text) + "\n").encode("utf-8"),
            capture_output=True,
            timeout=CHECK_TIMEOUT,
            check=False,
            env={"PATH": os.defpath, "NO_PROXY": "127.0.0.1", "NETRC": os.devnull},
        )
        batch = json.loads(result.stdout)
        if batch["schema"] == "little-canary-batch/v1" and batch["total"] == len(batch["items"]) == 1:
            state = batch["items"][0]["state"]
            if CLI_EXITS.get(state) == result.returncode:
                return state
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, IndexError, TypeError, RecursionError):
        return "unavailable"
    return "unavailable"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, exit_on_error=False)
    parser.add_argument("--ollama-port", type=int, default=11434)
    parser.add_argument("--canary-model", default="qwen2.5:1.5b")
    try:
        args, remaining = parser.parse_known_args()
        if remaining or not 1 <= args.ollama_port <= 65535:
            raise ValueError("Unsupported hook configuration.")
    except (argparse.ArgumentError, ValueError):
        # The OpenHands exit code 2 is reserved for an intentional veto.
        inspection = "unavailable"
    else:
        text = read_prompt(sys.stdin.buffer.read(MAX_EVENT_BYTES + 1))
        inspection = "unsupported" if text is None else inspect_prompt(
            text, ollama_port=args.ollama_port, canary_model=args.canary_model,
        )

    exit_code = HOOK_EXITS[inspection]
    print(_diagnostic(inspection, blocked=exit_code == 2), file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
