# Little Canary for Qwen Code

[简体中文](README.zh-CN.md)

This optional Hermes Labs extension screens the text that Qwen Code captures in
`submitted_prompt` before the primary model receives the turn. It sends that
field to Little Canary on `127.0.0.1`. The tested host is Qwen Code **0.30.3**
on macOS.

## Install and run

Use Python 3.9+ (`python3` on PATH), Qwen Code, and local Ollama with
`qwen2.5:1.5b` installed. Start Little Canary 0.5.2 in one terminal.

```sh
NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 \
  uvx --from little-canary==0.5.2 little-canary serve --mode block \
  --canary-model qwen2.5:1.5b --ollama-url http://127.0.0.1:11434 --timeout 10
```

Before accepting Qwen's installation prompt, review the bundled hook
definition and script. [Extension manifest](qwen-extension.json) ·
[Screening script](screen_submission.py)

Install from the root of a Little Canary checkout containing this extension.

```sh
qwen extensions install ./plugins/qwen-code
qwen extensions list
```

Set `qwen_hook_dir` to the installed extension path shown in that list.
Enable screening for this installation, then run Qwen normally.

```sh
qwen_hook_dir='/absolute/path/to/little-canary-prompt-screening'
python3 -I "$qwen_hook_dir/screen_submission.py" enable --record-status
qwen
```

The same configuration applies to `qwen -p 'Describe a green tile.'`.
The hook reads its private `screening-config.json` in the installed extension
directory. If the configuration is missing or invalid, the hook allows the
turn uninspected. Add `--port PORT` to `enable` when the service uses a port
other than the default 18421.

The optional `--record-status` flag records time, inspection, route and a
fixed detail string in `screening-status.jsonl` beside the installed hook.
Qwen Code 0.30.3 can omit the hook's informational message in terminal output.
Use the status file to read the recorded results.

## Read the result

| Inspection | Route |
| --- | --- |
| `exercised` | The service completed the behavioral check on the text Qwen supplied in `submitted_prompt`. `safe: true` allows the turn and `safe: false` withholds it. |
| `structural-only` | A structural rule withholds the turn before the behavioral check. |
| `unavailable` | The hook withholds the turn if the service returns the Boolean `safe: false`, even with missing coverage fields. The reason says when a long text was stopped because its check did not finish or did not start. That is not a finding. Otherwise, an incomplete check or service failure lets the turn continue. |
| `uninspected` | A disabled hook or missing captured text lets the turn continue without a Little Canary check. |

The scope is the field Qwen supplies. An unchanged history resubmission in
the tested TUI supplied the field again and was screened again. An invocation
without that field remains uninspected. When Qwen supplies a compact placeholder
for a large paste, the original clipboard text remains uninspected. Files,
attachments, prior turns and tool results are outside this scope. Tool
continuations skip the event. Keep runtime controls for tools and data access
in place.

## Disable or remove

Disable screening for this installation with the installed script.

```sh
python3 -I "$qwen_hook_dir/screen_submission.py" disable
```

To remove the extension, its configuration and its status file, run
`qwen extensions uninstall little-canary-prompt-screening` and restart Qwen.
Stop the separate Little Canary server in its own terminal when finished.

Maintained by Hermes Labs under [Apache 2.0](LICENSE).
