# Little Canary for Pi and Oh My Pi

Screen submitted text for prompt injection through a local Little Canary
service. Advisory mode warns and continues. With a blocking policy, an
explicit unsafe verdict asks the host to stop the input. If screening is
unavailable, the extension warns and continues.

**Upgrade warning.** In Oh My Pi 19.6.1, version 0.5.1 from npm can show a block notice
and still send the input to the model. Version 0.5.2 returns both hosts’
stop signals. In RPC tests with synthetic verdicts, Pi 1.10.0 and Oh My Pi
19.6.1 stopped before the agent turn on an unsafe verdict and forwarded the
safe control to a local model stub.

## Install in your client

Use one install method per profile. Choose your client below, confirm that
it lists version 0.6.0 and restart the client.
The extension needs a [running screening service](#run-the-screening-service).

**Oh My Pi**

```sh
omp plugin install @hermes-labs/little-canary-pi@0.6.0
omp plugin list --json
```

**Pi**

```sh
pi install npm:@hermes-labs/little-canary-pi@0.6.0
pi list
```

For a source installation, use the
[Oh My Pi source install](https://github.com/hermes-labs-ai/little-canary/blob/main/docs/host-capability-matrix.md#oh-my-pi)
or use this historical Pi revision to reproduce the dual-host fix. Its source
manifest still says 0.5.1. The 0.5.1 npm package lacks that fix.

```sh
pi install git:github.com/hermes-labs-ai/little-canary@1407c0f3c578ed02c1fedf0b96c023aa5391f321
pi list
```

## Replay the analyzer

Run the recorded Python analyzer check with [uv](https://docs.astral.sh/uv/).
Install the Python service separately from the extension.

```sh
uvx --from little-canary==0.6.0 little-canary demo --replay
```

With Python and pip, install the same release and run the CLI.

```sh
python -m pip install little-canary==0.6.0
little-canary demo --replay
```

Expect `PASS` for the clean case, `BLOCK` for the recorded test case, and
`REPLAY VERIFIED`. Replay exercises the analyzer against recorded canary
output with zero model calls. `REPLAY UNAVAILABLE` means the build could
not exercise a recording.

## Run the screening service

Requires Python 3.9+ and [Ollama](https://ollama.com/). Install Little Canary,
pull the model, and keep the screening service running while you use Pi.

```sh
pip install little-canary
ollama pull qwen2.5:1.5b
little-canary serve --mode advisory
```

The extension sends the current input to `http://127.0.0.1:18421/check`. Set
`LITTLE_CANARY_ENDPOINT` to another HTTP loopback `/check` URL if needed. The
package does not include the Python service or model weights.

## Scope

The extension uses Pi's `input` event. It checks submitted text from Pi's
interactive, RPC, and extension-sourced input before agent processing. Pi runs
registered extension commands before this event, so those commands bypass this
check. Pi expands skills and prompt templates afterward; their added content
is not screened. The extension also does not inspect earlier conversation,
files, images, or tool results. If screening is unavailable or the input has no
text, Pi continues with a warning. A flag is a signal, not proof that the prompt is unsafe or safe.
See the [host capability matrix](https://github.com/hermes-labs-ai/little-canary/blob/main/docs/host-capability-matrix.md)
for tested Pi versions and boundaries.

## Help

[Read the Little Canary docs](https://littlecanary.ai/docs) or
[report a reproducible bug](https://github.com/hermes-labs-ai/little-canary/issues).
For help diagnosing a failure in your integration,
[describe the system and symptom in a written brief](https://hermes-labs.ai/#written-brief).
