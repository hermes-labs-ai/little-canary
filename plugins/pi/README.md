# Little Canary for Pi

Little Canary screens submitted Pi input through a local service before Pi
starts the agent turn. In advisory mode, a flagged prompt continues with a
warning. If the service returns an unsafe verdict under a blocking policy, the
extension handles the input before Pi sends it to a model.

**Oh My Pi users** — In Oh My Pi 19.6.1, version 0.5.1 from npm can display
a block notice and still send the input to the model. Version 0.5.2 sends both
hosts’ stop signals on an explicit unsafe verdict. The Pi install commands
below target Pi. See the [Oh My Pi test and source install](https://github.com/hermes-labs-ai/little-canary/blob/main/docs/host-capability-matrix.md#oh-my-pi).

## Replay the analyzer

Run the replay with [uv](https://docs.astral.sh/uv/).

```sh
uvx --from little-canary==0.5.1 little-canary demo --replay
```

With Python and pip, install the same release and run the CLI.

```sh
python -m pip install little-canary==0.5.1
little-canary demo --replay
```

Expect `PASS` for the clean case, `BLOCK` for the recorded test case, and
`REPLAY VERIFIED`. Replay exercises the analyzer against recorded canary
output with zero model calls. `REPLAY UNAVAILABLE` means the build could
not exercise a recording.

## Install in Pi

Install the extension from the reviewed GitHub source. This command pins
the commit that added the Oh My Pi fix.

```sh
pi install git:github.com/hermes-labs-ai/little-canary@1407c0f3c578ed02c1fedf0b96c023aa5391f321
pi list
```

Pi loads `plugins/pi/index.js` through the root manifest and keeps the
commit pinned on update. The Pi Package Catalog lists npm packages.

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
files, images, or tool results. If screening is unavailable, Pi continues with
a warning. A flag is a signal, not proof that the prompt is unsafe or safe.
See the [host capability matrix](https://github.com/hermes-labs-ai/little-canary/blob/main/docs/host-capability-matrix.md)
for tested Pi versions and boundaries.

## Help

[Read the Little Canary docs](https://littlecanary.ai/docs) or
[report a reproducible bug](https://github.com/hermes-labs-ai/little-canary/issues).
For help diagnosing a failure in your integration,
[describe the system and symptom in a written brief](https://hermes-labs.ai/#written-brief).
