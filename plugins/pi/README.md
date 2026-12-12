# Little Canary for Pi

Little Canary uses a local service to screen Pi input for prompt injection
before the agent turn. In advisory mode, a flagged prompt continues with a
warning. If the service returns an unsafe verdict under a blocking policy, the
extension handles the input before Pi sends it to a model.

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

Choose one installation method. If you found this package on npm or in
the [Pi catalog](https://pi.dev/packages), install it by name.

```sh
pi install npm:@hermes-labs/little-canary-pi
pi list
```

If the package is unavailable on npm, install the reviewed GitHub source
pinned to the 0.5.1 release.

```sh
pi install git:github.com/hermes-labs-ai/little-canary@5587b5565e90057785c3f30a03f58337cfeadee6
pi list
```

For Git installs, Pi loads `plugins/pi/index.js` through the root manifest
and keeps the commit pinned on update.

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
