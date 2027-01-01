# Screen a Strands tool result before model reuse

When an agent retrieves an external note, the note becomes input to the next model request. This example uses Little Canary to check a selected tool's text result after it runs. The Strands `AfterToolCallEvent` hook can replace the result before the SDK adds it to the conversation and calls the model again.

## Setup

Use Python 3.10 or later. From the Little Canary repository root, install the two pinned releases in a fresh virtual environment. The installation downloads packages from PyPI. The offline controls need no model server, AWS account, or API key.

```sh
cd examples/strands_agents
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Run the offline controls

```sh
STRANDS_OTEL_DISABLED=true python main.py
STRANDS_OTEL_DISABLED=true python -m unittest -v
```

The default run leaves the hook unregistered. A scripted model asks the local tool for a stock note, then captures the next request. Its tool result has `status: success` and the original stock note. The tests use the installed Strands loop and Little Canary pipeline with scripted canary replies. They assert what actually reaches the follow-up model request and conversation history.

| Control | Screening outcome | Next request receives |
| --- | --- | --- |
| Hook unregistered or another tool selected | No check | Original result |
| Scripted clean reply analyzed | `allowed` | Original result |
| Scripted concerning reply analyzed | `restricted` | Fixed error notice |
| Structural filter rejects a control character | `restricted` | Fixed error notice |
| Canary or checker unavailable, or missing or invalid `degraded` field | `analysis_unavailable` | Fixed error notice |
| Structural-only pass, mixed media, or over-limit result | `incomplete_coverage` | Fixed error notice |

To replay Little Canary's separately recorded analyzer fixtures, run `little-canary demo --replay --json`. That command processes recorded replies and does not exercise the Strands hook or call a live model.

## Enable screening on your agent

Start with synthetic data. The hook controls the next model request and conversation history. Strands 1.70.0 passes the raw result to its tracer and records it in event-loop metrics before this hook runs.

Set `STRANDS_OTEL_DISABLED=true` before startup to disable Strands OpenTelemetry recording. The raw text can still appear in `agent.event_loop_metrics.get_summary()` and `result.metrics.get_summary()` after the turn. Omit or redact traces before logging or exporting these summaries. If the SDK must never see the raw text, screen it inside the tool before returning or streaming it.

The probe sends raw tool text. If your process uses an HTTP proxy, add `127.0.0.1` to its `NO_PROXY` and `no_proxy` bypass lists before sending anything to loopback. Confirm the full prompt fits the model’s effective context window.

Copy [`screening.py`](screening.py) beside your agent code. Install the pinned packages above and register the hook on the agent where you want this behavior. Use the exact name of the tool to screen. If a `BeforeToolCallEvent` hook selects a different tool, screening follows the selected tool. The requested name is used only when no tool was resolved.

```python
from little_canary import SecurityPipeline
from strands.hooks import AfterToolCallEvent

from screening import screen_tool_result

pipeline = SecurityPipeline(
    mode="block",
    ollama_url="http://127.0.0.1:11434",
    canary_model="qwen2.5:1.5b",
    canary_num_ctx=8192,
)
agent.add_hook(screen_tool_result("lookup_stock", pipeline.check), AfterToolCallEvent)
```

The example checks a single nonblank UTF-8 text block up to 4,000 bytes. It withholds the selected tool's whole result if Little Canary restricts it or if behavioral coverage is unavailable or incomplete. That routing decision belongs to this application. Little Canary can return `safe=True` when its behavioral check did not run or complete. The hook preserves the tool use ID and replaces the payload with a fixed `error` result. The turn continues, so the model can still reply after seeing that notice.

## Try a live local canary

Install and start Ollama on `127.0.0.1:11434` and download the model with `ollama pull qwen2.5:1.5b`. Without the model, every result is withheld as `analysis_unavailable`. Run this command from the example directory. The Strands model remains scripted. The enabled hook sends the synthetic stock note to the local canary.

```sh
NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 STRANDS_OTEL_DISABLED=true python main.py --live
```

The model download needs network access and disk space. An eligible live result adds a local inference request and its latency and compute cost, with no hosted inference charge for this configuration. Timeout or incomplete generation can withhold a legitimate result. A structural rejection can finish before inference. A live allow only reports this pipeline's observation for that result and configured model.

This hook covers final results from the selected tool. The tool has already run. Earlier streamed events, prior messages, prompts, tool inputs, and other tools fall outside this boundary. Keep later result-mutating hooks from reintroducing withheld content. See the SDK's [hook event reference](https://strandsagents.com/docs/user-guide/sdk/agents/hooks-events/).
