# Little Canary for LLM

`llm little-canary --stdin` screens text you pipe or redirect into [LLM](https://llm.datasette.io/)
using the released [Little Canary](https://littlecanary.ai/) pipeline. Your script decides
whether to forward the text to a separate model call.

## Install and run

Use a separate Python environment for LLM. Installing this plugin alongside Little Canary 0.6.0 would downgrade the library.
The plugin was tested with LLM 0.38 and installs Little Canary 0.5.2.
Start Ollama 0.40.22 with `qwen2.5:1.5b` already installed, or select an
installed local GGML model with `--model`. The command connects directly to
`127.0.0.1` and ignores environment proxy settings. It verifies the Ollama
version before sending text and disables prompt truncation and context shifting.
An unsupported version, an HTTP redirect, or a rejected over-context input
returns `DEGRADED`. Use `--ollama-port` to select another local port.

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
result from the configured canary model.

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
