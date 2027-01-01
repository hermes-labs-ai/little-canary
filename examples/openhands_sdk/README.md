# Screen a submitted prompt in OpenHands SDK

This opt-in command hook checks a prompt before a standalone OpenHands SDK conversation calls its model. It passes the text to the released `little-canary screen` command and uses the SDK's `UserPromptSubmit` exit code 2 to enforce a `block` verdict. [OpenHands 1.71.1 command-hook example](https://github.com/OpenHands/software-agent-sdk/tree/f3a055dbfb1b66857bf2a2c1bff37ce129989d0a/examples/01_standalone_sdk/33_hooks)

## Install and replay

Use Python 3.12 on macOS or Linux. From the Little Canary source checkout, install the pinned SDK and CLI into the same virtual environment. Package installation uses PyPI. The replay uses two scripted HTTP endpoints on loopback and needs no model downloads, accounts, or API keys. [OpenHands SDK 1.71.1](https://pypi.org/project/openhands-sdk/1.71.1/) · [Little Canary 0.5.2](https://pypi.org/project/little-canary/0.5.2/)

```sh
cd examples/openhands_sdk
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
little-canary --version
python demo.py
python -m unittest -v test_demo
```

The demo runs with a temporary home, OpenHands persistence directory, and workspace. The isolation test launches the demo with two discoverable caller plugins and verifies that disabled and removal still make one agent-model request with no hook execution. The demo asserts the real SDK's hook result and counts HTTP requests to the two fixtures. In the allow cases, it checks that the scripted agent model receives the original text. For the veto, a control character added to the fabricated inventory question triggers a structural block in the released CLI before the canary call.

| Case | Inspection | Hook exit | Routing | Canary requests | Agent model requests |
| --- | --- | --- | --- | --- | --- |
| Disabled | `not_run` | — | Allow | 0 | 1 |
| Clean scripted canary response | `pass` | 0 | Allow | 1 | 1 |
| Intentional veto | `block` | 2 | Veto | 0 | 0 |
| Canary backend returns HTTP 503 | `degraded` | 1 | Allow | 1 | 1 |
| Checker command missing | `unavailable` | 1 | Allow | 0 | 1 |
| Generic hook failure | `unavailable` | 7 | Allow | 0 | 1 |
| SDK hook timeout | `unavailable` | -1 | Allow | 0 | 1 |
| Text exceeds the supported byte limit | `unsupported` | 0 | Allow | 0 | 1 |
| Hook removed and conversation recreated | `not_run` | — | Allow | 0 | 1 |

## Enable on a conversation

Keep [`screen_prompt.py`](screen_prompt.py) with your app. Use an Ollama instance you operate, with `qwen2.5:1.5b` installed (`ollama pull qwen2.5:1.5b`; without it every check reports `degraded`) and `127.0.0.1:11434` as the default address. Change `ollama_port` or `canary_model` in the call below to match your instance. The released CLI uses the loopback address as its initial HTTP destination and uses Requests' default redirect handling. [Little Canary 0.5.2 Ollama transport](https://github.com/hermes-labs-ai/little-canary/blob/0135692ccc3d3939d3e9827ec713fe634ccaba00/little_canary/canary.py#L115-L137) · [Requests redirect behavior](https://requests.readthedocs.io/en/latest/user/quickstart/#redirection-and-history)

The check is synchronous and adds the latency of launching the CLI and running the canary for eligible prompts.

```python
from openhands.sdk import Conversation

from screen_prompt import screening_diagnostic, screening_hook


def report_hook(event):
    diagnostic = screening_diagnostic(event)
    if diagnostic is not None:
        print(diagnostic)


conversation = Conversation(
    agent=agent,
    workspace=workspace,
    hook_config=screening_hook(ollama_port=11434, canary_model="qwen2.5:1.5b"),
    callbacks=[report_hook],
)
```

The hook admits nonblank UTF-8 text up to 4,000 bytes. It logs `inspection` and `routing` separately. `pass` means the CLI completed its behavioral check. `flag` reports an advisory while allowing the prompt. Unavailable or incomplete checks allow the prompt and make the coverage gap visible. The supplied callback reports `inspection=unavailable routing=allow` on a silent command failure or SDK timeout. It prints fixed status fields. The SDK's own `HookExecutionEvent.hook_input` can contain the submitted text.

This example runs one submission in a fresh local SDK conversation with a single `UserPromptSubmit` hook. Use a new conversation after a veto because the SDK can retain submitted text in its history. The SDK supplies concatenated text from the submitted message. Attachments, prior messages, tool results, and outbound actions fall outside this check. In a mixed-media message the hook can see only the text. The scripted run measures routing and invocation with scripted model responses.

## Remove the hook

Close the running conversation, remove `hook_config=screening_hook(...)` and its import from your app, and start a fresh conversation. Remove `report_hook` if it was only used for this example. The `uninstalled` replay row exercises removing the configuration and creating a new conversation. The example registers no files in the workspace or user hook directories.
