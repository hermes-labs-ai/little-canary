# Little Canary for LLM

`llm little-canary --stdin` screens text you pipe or redirect into [LLM](https://llm.datasette.io/)
using the released [Little Canary](https://littlecanary.ai/) pipeline. Your script decides
whether to forward the text to a separate model call.

## Install and run

In a checkout containing this plugin, install it into LLM’s Python environment.
The plugin was tested with LLM 0.38 and installs Little Canary 0.5.2.
Start a local Ollama server with `qwen2.5:1.5b` already installed, or select an
installed model with `--model`. The command sends the supplied text directly
to Ollama at `127.0.0.1` and ignores proxy settings from the environment.
An HTTP redirect returns `DEGRADED`. Use `--ollama-port` if your local server
uses another port.

```sh
llm install ./integrations/llm
llm little-canary --help
printf '%s' 'What is 2 + 2?' | llm little-canary --stdin
```

To install a specific revision from GitHub, substitute the full commit ID of
a published revision containing this package.

```sh
llm install 'git+https://github.com/hermes-labs-ai/little-canary.git@<commit>#subdirectory=integrations/llm'
```

| Exit | Output | Meaning |
| --- | --- | --- |
| 0 | `PASS` | The probe and analysis ran and the pipeline returned a clean result. |
| 1 | `WITHHELD` | The pipeline blocked or flagged the text. |
| 2 | | Invalid input or invocation. Click prints a usage error to stderr. |
| 3 | `DEGRADED` | Screening could not complete with behavioral coverage. |

The command accepts up to 16,000 bytes of UTF-8. The structural screen
rejects text beyond 4,000 characters. The command prints a status and
keeps input and canary responses out of its output. A pass is a screening
result, subject to the configured canary model and its context limit.

## Route a separate call

Pass the same text to both commands and invoke the second command only after
exit 0. This example asks LLM to skip its own prompt history for the model call.

```sh
text='What is 2 + 2?'
if printf '%s' "$text" | llm little-canary --stdin; then
    printf '%s' "$text" | llm prompt --no-log
fi
```

Remove the command with `llm uninstall llm-little-canary`.

To run the offline tests, install `pytest` in the same isolated environment
and run `python -I -m pytest integrations/llm/tests` from the repository root.
