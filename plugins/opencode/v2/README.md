# Little Canary for OpenCode 2

This source adapter uses the OpenCode 2.6.1 server plugin API. It screens the
text in newly submitted prompts and supported text in direct tool results
through a Little Canary loopback service. Checks connect directly to that
service and bypass environment HTTP proxies.

Prompt screening is advisory. The submitted prompt continues unchanged, even
when the service rejects its text. A rejected direct tool result has its
supported text replaced before the next model request. The tool has already
run. Code Mode calls and its `execute` result are skipped. Text returned
through a direct tool such as `wait` can be screened. Screening covers
supported text fields while preserving structured output and non-text parts.
Prior messages and tool arguments are outside its coverage.

## Install from source

1. Start the [Little Canary loopback service](../README.md#set-up). Use
   block mode to reject covered tool-result text. Use the same 0.6.0
   checkout and skip the OpenCode 1 registration command.
2. Add the absolute path to the `plugins/opencode/v2` directory in your
   Little Canary checkout to the `plugins` array in your project's OpenCode
   2 configuration. Replace any earlier Little Canary entry and preserve
   the other entries.

```json
{
  "plugins": [
    { "package": "/absolute/path/to/little-canary/plugins/opencode/v2" }
  ]
}
```

Keep the checkout in place so OpenCode can load the entry and its shared
screening module. Restart OpenCode in the project, submit a benign prompt,
and confirm the service receives a screening request. For a running local
server, `opencode plugin list --server <url>` shows the `little-canary`
plugin ID after the project opens.

The adapter writes fixed diagnostics to OpenCode server stderr. In standalone
CLI runs, use `--print-logs` to see them. An unavailable service leaves content
in place and writes a diagnostic. Allowed content also stays in place, with a
coverage warning unless the canary and analysis both report `exercised` and
`degraded` is false. A prompt without text is reported as not checked. Known flags remain visible alongside this warning.
