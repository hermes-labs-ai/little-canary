# Little Canary for OpenClaw

This native OpenClaw plugin screens the current prompt at `before_agent_run`,
after OpenClaw builds the prompt and before supported embedded or CLI runners
submit it to a model. It sends that prompt to a separately running Little
Canary 0.6.0 service on loopback. An explicit unsafe verdict blocks the run.

## Install

Use OpenClaw 2026.12.8 on a supported Node runtime. From this repository's
root, install and start the matching Python service with local Ollama:

```sh
python3 -m pip install .
ollama pull qwen2.5:1.5b
little-canary serve --mode block --canary-model qwen2.5:1.5b
```

The service requirement is `little-canary==0.6.0`. Confirm with
`little-canary --version`.

From the same checkout, install the adapter and grant the conversation hook
access it needs:

```sh
openclaw plugins install ./plugins/openclaw
openclaw plugins enable little-canary-openclaw
openclaw config set plugins.entries.little-canary-openclaw.hooks.allowConversationAccess true
openclaw plugins inspect little-canary-openclaw --runtime
```

Review the conversation-access grant before enabling it. Keep the Python
service running when you use the adapter. For OpenClaw 2026.9.5 and 2026.9.6,
see the [v0.5.1 adapter instructions](https://github.com/hermes-labs-ai/little-canary/blob/v0.5.1/plugins/openclaw/README.md).

## Boundary and failure behavior

Only the current `event.prompt` is screened. This plugin does not inspect
session history, tool results, or later text the agent reads. An explicit
`safe: false` service verdict blocks the run before model submission. This also applies when coverage is degraded. A service error, malformed response or incomplete inspection on an otherwise allowed verdict warns and continues. An empty prompt also warns and continues. A blocked prompt over the service's length limit is reported as too long, with a note if there are other findings. If the service only flags a long prompt (advisory mode), the run continues and the same text goes to OpenClaw's log. Warnings appear only in that log, not in the chat. The plugin does not expose a fail-closed setting. OpenClaw's
isolated `agent exec` path bypassed this hook in the tested 2026.9.5 host and
is outside the claimed coverage.

The adapter accepts only an `http://127.0.0.1:<port>` service URL (default:
`http://127.0.0.1:18421`) and rejects redirects. It sends the prompt to that
loopback service and does not log prompt text. The service's configured canary
backend determines whether processing remains on the same machine; the
default Ollama URL is loopback. If you use a proxy, include `127.0.0.1` in both `NO_PROXY` and `no_proxy` for the host and service. Test with synthetic data first. This is a sensing layer, not a security
guarantee or a replacement for tool policy and sandboxing.

Source, tests, and the host capability matrix live in the
[Little Canary repository](https://github.com/hermes-labs-ai/little-canary).
