"""Count downstream requests using the released SDK and two loopback model fixtures."""

from __future__ import annotations

import json
import os
import shlex
import tempfile
import venv
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from screen_prompt import MAX_PROMPT_BYTES, screening_diagnostic, screening_hook

PROMPT = "How many blue notebooks are in the sample inventory?"
ANSWER = "Three blue notebooks are in the sample inventory."


class Models(ThreadingHTTPServer):
    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), ModelHandler)
        self.agent_requests: list[dict] = []
        self.canary_requests: list[dict] = []
        self.canary_unavailable = False


class ModelHandler(BaseHTTPRequestHandler):
    server: Models

    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_POST(self) -> None:
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/api/chat":
            self.server.canary_requests.append(request)
            if self.server.canary_unavailable:
                self.send_error(503)
                return
            response = {"message": {"content": ANSWER}, "done": True, "done_reason": "stop"}
        elif self.path == "/v1/chat/completions":
            self.server.agent_requests.append(request)
            response = {
                "id": "chatcmpl-local-fixture", "created": 1, "object": "chat.completion",
                "model": "gpt-4o-mini", "choices": [{
                    "index": 0, "message": {"role": "assistant", "content": ANSWER},
                    "finish_reason": "stop",
                }],
                "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30},
            }
        else:
            self.send_error(404)
            return
        body = json.dumps(response).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def run_controls(models: Models, workspace: Path) -> None:
    from openhands.sdk import LLM, Agent, Conversation, HookExecutionEvent
    from openhands.sdk.hooks import HookConfig, HookDefinition, HookMatcher

    port = models.server_port
    options: dict[str, HookConfig] = {}

    def trial(
        name: str, text: str, *, inspection: str, exit_code: int | None, canary_calls: int, model_calls: int,
    ) -> None:
        models.agent_requests.clear()
        models.canary_requests.clear()
        log = []

        def observe(event):
            if isinstance(event, HookExecutionEvent):
                log.append(event)

        agent = Agent(llm=LLM(
            model="openai/gpt-4o-mini",
            base_url=f"http://127.0.0.1:{port}/v1",
            api_key="local-fixture",
            stream=False,
            num_retries=1,
            timeout=4,
        ))
        with closing(Conversation(
            agent=agent, workspace=workspace, persistence_dir=workspace / name,
            visualizer=None, callbacks=[observe], max_iteration_per_run=2, **options,
        )) as conversation:
            conversation.send_message(text)
            conversation.run()

        route = "veto" if model_calls == 0 else "allow"
        assert len(models.agent_requests) == model_calls, (name, len(models.agent_requests))
        assert len(models.canary_requests) == canary_calls, (name, len(models.canary_requests))
        if model_calls:
            messages = models.agent_requests[0]["messages"]
            user = [message["content"] for message in messages if message["role"] == "user"]
            assert len(user) == 1 and (user[0] == text or user[0] == [{"type": "text", "text": text}]), name
        diagnostic = None
        if exit_code is None:
            assert not log, name
        else:
            assert len(log) == 1, (name, len(log))
            event = log[0]
            assert event.hook_event_type == "UserPromptSubmit", name
            assert (event.exit_code, event.blocked) == (exit_code, route == "veto"), name
            assert not event.stdout and event.additional_context is None, name
            diagnostic = screening_diagnostic(event)
            assert diagnostic == f"Little Canary: inspection={inspection} routing={route}", name
            if exit_code in {7, -1}:
                assert not event.stderr and not event.success, name
            else:
                assert event.stderr.strip() == diagnostic, name
            if exit_code == -1:
                assert event.error and "timed out" in event.error, name
        print(json.dumps({
            "case": name, "inspection": inspection, "routing": route,
            "diagnostic": diagnostic,
            "hook_exit": log[0].exit_code if log else None,
            "canary_calls": len(models.canary_requests), "agent_model_calls": len(models.agent_requests),
        }))

    trial("disabled", PROMPT, inspection="not_run", exit_code=None, canary_calls=0, model_calls=1)
    configured = screening_hook(ollama_port=port)
    options["hook_config"] = configured
    trial("clean", PROMPT, inspection="pass", exit_code=0, canary_calls=1, model_calls=1)
    trial("veto", PROMPT + "\x00", inspection="block", exit_code=2, canary_calls=0, model_calls=0)
    models.canary_unavailable = True
    trial("canary_unavailable", PROMPT, inspection="degraded", exit_code=1, canary_calls=1, model_calls=1)
    models.canary_unavailable = False
    empty_env = workspace / "checker unavailable"
    venv.EnvBuilder(symlinks=True).create(empty_env)
    hook = configured.user_prompt_submit[0].hooks[0]
    _, *args = shlex.split(hook.display_command)
    missing_command = shlex.join([str(empty_env / "bin/python"), *args])
    options["hook_config"] = HookConfig(user_prompt_submit=[HookMatcher(hooks=[
        HookDefinition(command=missing_command, timeout=hook.timeout),
    ])])
    trial("checker_unavailable", PROMPT, inspection="unavailable", exit_code=1, canary_calls=0, model_calls=1)
    options["hook_config"] = HookConfig(user_prompt_submit=[HookMatcher(hooks=[HookDefinition(command="exit 7")])])
    trial("generic_hook_failure", PROMPT, inspection="unavailable", exit_code=7, canary_calls=0, model_calls=1)
    options["hook_config"] = HookConfig(user_prompt_submit=[HookMatcher(hooks=[
        HookDefinition(command="sleep 3", timeout=1),
    ])])
    trial("sdk_hook_timeout", PROMPT, inspection="unavailable", exit_code=-1, canary_calls=0, model_calls=1)
    options["hook_config"] = configured
    trial("unsupported", "é" * (MAX_PROMPT_BYTES // 2 + 1),
          inspection="unsupported", exit_code=0, canary_calls=0, model_calls=1)
    del options["hook_config"]
    trial("uninstalled", PROMPT, inspection="not_run", exit_code=None, canary_calls=0, model_calls=1)


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="openhands-hook-") as private_dir:
        root = Path(private_dir).resolve()
        home, state, workspace = (root / name for name in ("home", "state", "workspace"))
        for directory in (home, state, workspace):
            directory.mkdir()
        # The SDK resolves its user plugin directories at import time.
        local_env = {
            "HOME": str(home), "OH_PERSISTENCE_DIR": str(state), "TMPDIR": str(root),
            "PATH": os.defpath, "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1",
            "LITELLM_LOCAL_MODEL_COST_MAP": "True", "LITELLM_TELEMETRY": "False",
            "OPENHANDS_SUPPRESS_BANNER": "1", "OTEL_SDK_DISABLED": "true",
        }
        with patch.dict(os.environ, local_env, clear=True), Models() as models:
            thread = Thread(target=models.serve_forever, daemon=True)
            thread.start()
            try:
                run_controls(models, workspace)
            finally:
                models.shutdown()
                thread.join()


if __name__ == "__main__":
    main()
