# Little Canary for Claude Code

Little Canary screens the submitted prompt before a Claude Code turn starts. It
sends the current prompt to a separately running Little Canary service on your
machine. The service uses a tool-free canary model and structural checks to
return a verdict. In advisory mode, a flagged prompt continues with a visible
warning. This `UserPromptSubmit` hook is the Claude Code adapter for
the [open-source Little Canary project](https://github.com/hermes-labs-ai/little-canary);
the repository README explains the detector and its [known limits](https://github.com/hermes-labs-ai/little-canary#what-little-canary-is-and-isnt).

## Set up

Requires Python 3.9+ and [Ollama](https://ollama.com/). Install Little Canary,
pull the model, and keep the screening service running while you use Claude Code:

```sh
pip install little-canary
ollama pull qwen2.5:1.5b
little-canary serve --mode advisory
```

In Claude Code, install the plugin from the Hermes Labs marketplace:

```sh
claude plugin marketplace add hermes-labs-ai/plugins
claude plugin install little-canary@hermes-labs
```

If this fails with `Cannot add marketplace "hermes-labs"`, follow [these two steps](https://github.com/hermes-labs-ai/plugins#if-you-added-hermes-labs-from-another-repository).
Do not remove the old marketplace. That uninstalls its plugins.

The plugin contains the hook adapter, not the Python service or model weights.
It uses `http://127.0.0.1:18421/check` by default.

### Settings

Set these in the environment that starts Claude Code. **Not released yet:** the
0.6.0 plugin accepts a wait of at most 5000 milliseconds. The rest of this page
describes the source on the main branch.

| Variable | Default | What it does |
| --- | --- | --- |
| `LITTLE_CANARY_TIMEOUT_MS` | `3000` | How long the hook waits for a check, from 100 to 30000 milliseconds |
| `LITTLE_CANARY_FAILURE_MODE` | `allow` | `allow` lets a prompt continue with a warning when it was not checked. `deny` blocks it |
| `LITTLE_CANARY_ENDPOINT` | `http://127.0.0.1:18421/check` | Another HTTP loopback `/check` URL |

**A check slower than the wait is skipped.** By default the prompt then goes
through with a warning, even when the service runs in block mode. If unchecked
prompts must not reach Claude, set `LITTLE_CANARY_FAILURE_MODE=deny` and test it
with the service stopped. If your model needs more than 3 seconds, raise
`LITTLE_CANARY_TIMEOUT_MS`. Each prompt can then wait that long.

A prompt over the service's length limit is not checked in full. Block mode stops
it. Advisory mode flags it and lets it continue. Both say that it was too long,
and whether anything else was found. An empty prompt is reported as not checked.
The service refuses a request over 64 KiB, so a prompt that large
follows `LITTLE_CANARY_FAILURE_MODE` like any other missed check.

## Coverage and data handling

The adapter sends only the current submitted prompt to the configured loopback
service. It does not inspect earlier conversation, files Claude reads, tool
arguments, or tool results. It does not log prompt text or send it to a remote
service. The service's configured canary backend determines where model
processing happens; the default Ollama endpoint is local.

With the advisory setup above, flags and unavailable screening let Claude Code
continue with a warning. A flag is a signal, not proof that the prompt is unsafe
or safe. This adapter was tested in Claude Code; no Claude chat or Cowork coverage
is claimed. See the [host capability matrix](https://github.com/hermes-labs-ai/little-canary/blob/main/docs/host-capability-matrix.md)
for other policies and observed host boundaries.
