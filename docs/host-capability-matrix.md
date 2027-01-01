# Host capability matrix

Choose an integration by the action your host can take. These controls
operate at different points in a turn.

- **Prompt screening** checks submitted text. A warning may still let the
  original prompt reach the model.
- **Tool veto** prevents a tool from running. Little Canary ships
  this control for Hermes Agent.
- **Returned-text screening** can withhold a result after the tool runs,
  before the next model request. OpenCode and the Strands Agents example
  support this for selected text. The tool's side effects remain.

A host's ability to refuse a prompt does not establish that a plugin ran.
Read the evidence for your version below. A shipped example needs explicit
setup. An earlier host observation does not certify a later package release.

The machine-readable source of truth for this page is
[`host-capability-matrix.json`](host-capability-matrix.json), enforced by
`tests/test_host_capability_matrix.py`. Its `certified_on` field records the
original matrix baseline. Individual rows describe later runs where available.

## Matrix

| Host | Observed version | Inbound event | Can refuse the prompt? | Little Canary ships it | Outbound tool veto shipped |
|---|---|---|---|---|---|
| Claude Code | 2.1.261 | `UserPromptSubmit` | **yes** — `{"decision":"block"}` | yes | no |
| Qwen Code | 0.30.3 | `UserPromptSubmit` | **yes** — `{"decision":"block"}` | opt-in native extension | no |
| OpenCode | 1.18.32 | `chat.message` | **no** — warning only | yes | no |
| OpenCode 2 | 2.6.1 | `session.prompt` | **no** — warning only | source adapter | no |
| Pi | 0.87.1, 0.99.2 and 1.10.0 | `input` | **yes** — `{"action":"handled"}` | yes | no |
| Codex CLI | 0.154.0 | `UserPromptSubmit` | **yes** — `{"decision":"block"}` | installed, interception unobserved | no |
| Gemini CLI | 0.32.1 and 0.72.0 | `BeforeAgent` | **yes** — `{"decision":"deny"}` | yes | no |
| OpenClaw | 2026.12.8 | `before_agent_run` | **yes** — `{ "outcome": "block" }` | yes, supported embedded/CLI runners | no |
| OpenAI Agents SDK | 0.22.0 | `InputGuardrail` | **yes** — tripwire | yes | no |
| Hermes Agent | 0.21.4 | `pre_llm_call` | **no** — context injection only | yes, annotation only | **yes** — `pre_tool_call` |
| GitHub Copilot CLI | 1.0.84-5 | `userPromptSubmitted` | **no** — rewrite/annotate only | **no artifact shipped** | no |
| Microsoft Agent Framework | 1.26.0 | `ChatMiddleware.process` | **yes** — `MiddlewareFailure` | standalone Python example | no |
| Strands Agents | 1.70.0 | — | — | standalone Python tool-result example | no |
| agentgateway | 1.8.1 standalone | `POST /request` guardrail webhook | **yes** — explicit `reject` mode | standalone Python example | no |
| OpenHands SDK | 1.71.1 | `UserPromptSubmit` | **yes** — exit 2 | standalone command-hook example | no |
| LLM CLI | 0.38 | — | — | standalone stdin command | no |
| Dify Community Edition | 1.20.0 | — | **no** — workflow controls routing | explicit structural-only Tool node | no |

### How 0.6.0 handles incomplete coverage

For Claude Code, Gemini CLI, Pi, OpenClaw and both OpenCode adapters,
`safe: true` permits routing. Completed inspection also requires
`degraded: false`, `canary_status: exercised` and `analysis_status: exercised`.
If any field is missing or inconsistent, these adapters warn and allow the
prompt by default. Claude Code and Gemini CLI can instead deny it with
`LITTLE_CANARY_FAILURE_MODE=deny`. The same command hook requires trust
before it can run in Codex.

These rules describe the current source. The installed-host observations
below apply to the tested versions and controls. They do not establish that
each host ran the updated coverage checks.

### Claude Code

The `UserPromptSubmit` hook can refuse a submitted prompt. Claude Code
2.1.261 ran the hook with Little Canary 0.3.7. Files, tools and later
messages are outside that observation.

### Qwen Code

The [native extension](../plugins/qwen-code/) sends only Qwen's captured
`submitted_prompt` projection to the loopback Little Canary service. The
operator enables screening with the installed script. The hook reads its
enablement, loopback port and status preference from the private configuration
beside that script. With Qwen Code 0.30.3 on
macOS, a scripted local verdict withheld the headless turn before any primary
model request. The installed extension screened a fresh interactive submission
and first headless submission. A tool continuation made a second primary model
request within the same turn, with one screening call for the original prompt.

An exercised check covers the captured projection. When the projection
contains only a paste placeholder, the expanded clipboard text remains
uninspected. An unchanged recalled line in the tested TUI supplied the field
again and was screened again. When Qwen omits the captured field, the turn
proceeds uninspected. An explicit Boolean `safe: false` withholds the turn even
when missing coverage fields make inspection unavailable. Service failures and
passing verdicts with incomplete coverage allow the turn and report
`inspection=unavailable` in the optional local status file. This extension
covers the submitted projection before the primary model request.

### agentgateway

The [request webhook example](../examples/agentgateway/) sends one normalized
user message string to the loopback Little Canary checker. The released
agentgateway 1.8.1 binary forwarded the unchanged request after a synthetic
withheld verdict in audit mode. In reject mode it returned HTTP 403 with zero
stub model calls. It also exercised disabled, unsupported, checker failure,
timeout, concurrent requests, and removal controls.
A separate clean input reached the stub after one Little Canary 0.5.2 check
with pinned local Ollama and qwen2.5:1.5b. Responses and tool data are outside
this webhook's coverage.

The webhook defaults to audit and fail-open. Unsupported shapes proceed
unchecked. A timeout or checker error follows the gateway failure policy,
which can reject a request even in audit mode.

Agentgateway can also reject proxied MCP `tools/call` requests before they
reach the MCP server through a request-phase `mcpGuardrails` processor. The
runtime certification above covers the Little Canary inbound webhook.
[Pinned agentgateway 1.8.1 declaration](https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/mcp/guardrails/mod.rs#L79-L133).

### OpenHands SDK

The [standalone command-hook example](../examples/openhands_sdk/) uses
OpenHands SDK 1.71.1 and the released Little Canary 0.5.2 CLI. The hook maps
a `block` verdict to exit 2. The replay counted zero downstream requests for
the veto and one each for disabled, clean, unavailable checker, unavailable
backend, generic hook error, SDK timeout, over-limit input, and removal.
Both model endpoints used scripted loopback responses. The check covers
submitted text in a fresh local SDK conversation and allows the prompt when
inspection is unavailable.

### LLM CLI

The [standalone package](../integrations/llm/) uses `register_commands` to add
`llm little-canary --stdin`. An isolated LLM 0.38 installation used released
Little Canary 0.5.2. In loopback fixture tests, the caller forwarded text after
`PASS` only. A short benign probe passed on Ollama 0.40.22.
A longer benign probe returned `DEGRADED` after HTTP 400. An ordinary
`llm prompt` call went directly to its configured model. The command checks
for Ollama 0.40.22 before sending text to a local GGML model. It disables
prompt truncation and context shifting. A context rejection or an HTTP
redirect returns `DEGRADED`.

### Strands Agents

The [Python example](../examples/strands_agents/) registers `AfterToolCallEvent` for
a selected tool. If a hook changes the selection, the policy follows the
tool actually invoked. It uses the requested name only if no tool was resolved.
With Strands Agents 1.70.0 and Little Canary 0.5.2, an allowed
result reached the next scripted model request and conversation history as
returned. Restricted results and results with unavailable or incomplete coverage
were replaced with a fixed error result at both boundaries. The turn continued.

Strands 1.70.0 passes the raw result to its tracer and records it in
event-loop metrics before the hook runs. Even with `STRANDS_OTEL_DISABLED=true`,
`result.metrics.get_summary()` can contain withheld text. Omit or redact traces
before logging or exporting metrics.

### Dify

The [Dify plugin](../integrations/dify/) checks one mapped text value in a
Workflow Tool node with the structural filter from Little Canary 0.5.1. It
returns `blocked` and `reasons` for routing in the workflow. The node has no
model connection and cannot intercept other text or veto tool runs. Dify
Community Edition 1.20.0 installed the local package and returned the expected
results for plain text, a formatting character, and overlength text. Each
workflow run reported zero model tokens.

### Gemini CLI

On macOS, stock Gemini CLI 0.72.0 installed release 0.5.1 but failed to
launch its hook from a directory containing spaces. In that test,
the quoted hook command reached a loopback verdict fixture on each of four trials
with the same prompt. Exercised pass and degraded allow each reached the
mock model once. Rejected and degraded deny reached it zero times. These
mock trials measured prompt dispatch and made no external model calls.

### OpenAI Agents SDK

The guardrail checks the text of all user messages in the run input together on
every run. **It does not check tool results**, tool arguments, images, files, system
messages or model replies. With history kept by the API (`previous_response_id` or
`conversation_id`), the run input holds only the new messages, so a message missed
while the model was down is not checked again.

Once the user messages of a conversation are together over 4,000 characters, a
pipeline in block or full mode calls every later run in it unsafe and the SDK stops
it. Start a new session then. Do the same after any halt, because the SDK keeps the
halted message in the session. In unreleased source the result has
`coverage_reasons`, which also names a new message without text, such as an image.
That does not change whether the run continues. Offline tests ran with
openai-agents 0.30.0 and a stub model.

### Microsoft Agent Framework

The [Python middleware example](../examples/microsoft_agent_framework/) runs
against Agent Framework Core 1.26.0 and Little Canary 0.5.1. It checks the
combined text of user messages once before the next chat client call. It leaves other content
unchanged and records skipped user content explicitly. An unsafe verdict
raises the framework's `MiddlewareFailure` before the model call, even if
coverage metadata is malformed. Safe degraded verdicts and unavailable
screening allow the call by default. A valid observation exposes both
degraded coverage and the advisory flag.
The example's installed-host tests use an in-process fake model. This is a
source example maintained by Hermes Labs, with no outbound tool enforcement.

### OpenCode

The [OpenCode package](https://github.com/hermes-labs-ai/little-canary/tree/main/plugins/opencode) uses the 1.18.32 `chat.message`
hook to send the current user message's text parts to the Little Canary
loopback service. In an isolated run, a synthetic flagged verdict produced a
loopback request and a warning on stderr before the host reached its model
call. The same package also uses `tool.execute.after` to screen string tool
results. The five-file npm archive was installed in an isolated OpenCode
1.18.32 profile. A local mock provider requested a synthetic file read; pass,
unsafe, and unavailable service responses were exercised in separate runs.
The next model request received the original text on pass and unavailable, and
only a replacement notice on unsafe. Unavailable screening warned. This
certifies those hook paths with synthetic verdicts, not detector efficacy.

OpenCode 1.18.32 cannot refuse a prompt through this hook. The adapter can
replace rejected string tool results and supported MCP text fields. It
preserves non-text parts and resource URIs and never fetches a linked
resource. HTML comments, hidden-element text, Markdown and plain text reach
screening without stripping. These cases, including embedded MCP
`resource.text`, have offline adapter tests. The installed-host observation
covered string tool results. Prior turns, attachments and tool arguments
are outside this check.

### OpenCode 2

The [V2 source adapter](../plugins/opencode/v2/) screens submitted prompt text
through `session.prompt`. Little Canary writes diagnostics to OpenCode server
stderr. In standalone CLI runs, use `--print-logs` to see them. An unsafe
prompt verdict records an advisory and OpenCode continues with the original prompt.

The `tool.execute.after` hook can replace supported text in a completed direct
tool result before the next model request. In OpenCode 2.6.1, a loopback provider
received the original text after allowed, degraded, and unavailable screening,
and received the fixed notice after a rejected result. The provider read a
synthetic file in an isolated project. No remote model ran. The tool runs before
this check. The adapter skips Code Mode calls and the `execute` result.
Direct tool text, including text returned by `wait`, can be screened. The
adapter preserves structured output and non-text parts. Tool arguments and
prior conversation are outside its coverage.

#### How both OpenCode adapters treat coverage

An explicit `safe: false` warns on prompts and withholds covered tool text.
Incomplete allows keep the original text and warn, including any known advisory flag.
Service failures and request bodies over the server's 64 KiB limit also
warn and continue. Neither adapter can undo a tool call.

### Pi

The [Pi package](https://github.com/hermes-labs-ai/little-canary/tree/main/plugins/pi) registers `input`, which Pi calls after input
arrives and before agent processing. It sends only that input's text to the
Little Canary loopback service. Pi 0.87.1 loaded the package from a local path
in an isolated profile. In a print-mode run, a loopback service returning
`safe: false` caused the extension to return `{ "action": "handled" }`; Pi
reported the block and exited without a model call. Offline tests cover clean,
flagged, degraded, and unavailable-service results. This is host-dispatch
evidence using a synthetic verdict, not a live-model detection test.
Pi 0.99.2 also installed the extension natively with
`pi install git:github.com/hermes-labs-ai/little-canary@<commit>` in an isolated
profile; the same synthetic `safe: false` verdict was handled before any model
call, and a degraded verdict continued with a coverage warning.

The recommended advisory service mode emits warnings and lets input continue.
The Pi extension handles input only when the service explicitly returns an
unsafe verdict. It does not separately screen prior conversation, files, tool
results, or images. Pi runs registered extension commands before the `input`
event; those commands bypass this check. Skill and prompt-template expansion
happens after the event, so added content is not screened. Service failures
pass through with a warning.

#### Oh My Pi

Oh My Pi 19.6.1 [checks the boolean `handled`](https://github.com/can1357/oh-my-pi/blob/v19.6.1/packages/coding-agent/src/extensibility/extensions/runner.ts#L2940-L2945).
The npm release `@hermes-labs/little-canary-pi@0.5.1` sets only Pi’s
`action` field. In an isolated RPC test it showed a block notice, yet the
test input reached the mock model.

For a fresh profile, run `omp plugin install "$PWD/plugins/pi"` from the
root of a reviewed checkout containing the fix. Keep the checkout in place.
The extension returns both stop signals on `safe: false`. With the dual-signal adapter
in Oh My Pi 19.6.1 and Pi 1.10.0, the same RPC test stopped before the agent
turn. The `safe: true` control reached the mock model in both clients.
These checks used synthetic verdicts and cover only the RPC input path.

## Codex CLI — what was and was not certified

Codex CLI 0.154.0 reads Claude-shaped `hooks/hooks.json` manifests, resolves
`CLAUDE_PLUGIN_ROOT`, and implements a `UserPromptSubmit` hook whose command
output schema carries a real deny channel. Its embedded schema
`user-prompt-submit.command.output` is vendored verbatim at
[`host-evidence/codex-0.154.0-user-prompt-submit.command.output.schema.json`](host-evidence/codex-0.154.0-user-prompt-submit.command.output.schema.json):
`decision` accepts the single value `"block"`, alongside `reason`,
`continue`, `stopReason`, `suppressOutput`, `systemMessage`, and
`hookSpecificOutput`, with `additionalProperties: false`.

Every object the shipped adapter can emit — the block object, the advisory
`systemMessage` object, and the bare `{}` — validates against that schema.
`tests/test_host_capability_matrix.py` asserts this against the vendored copy,
so a future adapter change that adds a field Codex rejects fails offline.

**Install route — observed.** Against an isolated `CODEX_HOME`:

```bash
codex plugin marketplace add /path/to/little-canary
codex plugin add little-canary@hermes-labs
codex plugin list
```

reported `little-canary@hermes-labs  installed, enabled  0.3.8` and copied
`hooks/hooks.json` and `scripts/little_canary_user_prompt_submit.py` into the
plugin cache.

**Interception — not observed, and this matters.** In a headless `codex exec`
run with that plugin installed and enabled, the hook did not execute, the
prompt proceeded to the model call, and Codex printed nothing about it. No
hook-trust state was written. Codex gates hook execution behind an explicit
trust approval, which a non-interactive run cannot give.

The consequence is a security property, not a footnote: **under Codex, an
untrusted Little Canary hook screens nothing and says nothing.** Installed and
enabled is not the same as screening. A maintainer must approve the hook in an
interactive Codex session, and should confirm the approval took effect before
relying on it. Until someone records that observation, this row stays
`runtime_certified: false`.

## OpenClaw — supported embedded and CLI runners

The native plugin at [`plugins/openclaw`](https://github.com/hermes-labs-ai/little-canary/tree/main/plugins/openclaw) registers the
typed `before_agent_run` gate. [OpenClaw's hook contract](https://docs.openclaw.ai/plugins/hooks/prompt-and-session)
documents this hook after prompt construction and before model submission on
embedded and CLI runners;
it is not an input gate for Codex or Copilot harnesses. The adapter sends only
`event.prompt` to the local Little Canary `/check` endpoint and blocks only an
explicit `safe: false` verdict. It does not separately inspect `event.messages`
history or anything the agent reads or does later in the turn.

Grant the plugin `hooks.allowConversationAccess`. For rejection, use a service
mode that can return `safe: false` (`block` or `full`). An explicit unsafe
verdict blocks even when coverage is degraded. An incomplete `safe: true`
verdict, service error, unreadable response or request over the service's
64 KiB limit allows the run with a warning.

On December 11, 2026 (UTC), an isolated `openclaw agent --local` replay
used OpenClaw 2026.12.8, Node 24.22.3, and deterministic loopback services. The blocked control stopped
before the fake model. Clear, degraded, and unavailable-service controls
each reached it once. This verifies hook dispatch and adapter behavior.

The released [v0.5.1 adapter](https://github.com/hermes-labs-ai/little-canary/tree/v0.5.1/plugins/openclaw)
covers the earlier 2026.9.5 and 2026.9.6 observations. The isolated
`openclaw agent exec` path bypassed the hook on 2026.9.5.

## GitHub Copilot CLI — certified as unable to refuse a prompt

GitHub Copilot CLI 1.0.84-5 (app bundle 1.1.22, SDK protocol 3) has a hook
subsystem that includes `userPromptSubmitted`, documented as running *after*
the user submits a prompt. It has no deny channel. The SDK's own declarations,
vendored at
[`host-evidence/copilot-cli-1.0.84-5-hook-outputs.d.ts`](host-evidence/copilot-cli-1.0.84-5-hook-outputs.d.ts),
are unambiguous:

```ts
export interface UserPromptSubmittedHookOutput {
    modifiedPrompt?: string;
    additionalContext?: string;
    suppressOutput?: boolean;
}
```

A hook may rewrite the prompt or append context. It cannot refuse it. The
prompt reaches the model either way. Only `PreToolUseHookOutput` carries
`permissionDecision?: "allow" | "deny" | "ask"` — that is an *outbound* tool
control, not inbound screening.

Copilot's file-configured hooks also use a different manifest than Claude Code
and Codex: `.github/hooks/*.json`, `version: 1`, camelCase event names, and
`bash`/`timeoutSec` rather than `command`/`timeout`. The `plugins/claude-code`
manifest is not loadable by Copilot.

Little Canary therefore ships **no GitHub Copilot artifact**. A Copilot-facing
marketplace that lists this plugin is offering an install route for other
hosts; it is not evidence that Copilot screens prompts. This row is
artifact-certified from the installed SDK declarations. The Copilot CLI itself
was not installed on the machine used, so no run was exercised.

## Hermes Agent — tool veto

The `pre_llm_call` hook adds context. Even on a `BLOCK` verdict the prompt
can reach the model. The `pre_tool_call` hook returns
`{"action": "block", "message": ...}` to prevent tool execution for that turn.
The optional Docker route requires a reachable host Ollama service at
`host.docker.internal:11434`. The bundled Python library exposes
`ExternalScreener` to callers. The plugin does not invoke it on tool or
search results.

## Live-model caveats

The repository's offline tests verify wire contracts and routing. Historical
host runs and the separately identified live checks describe specific
configurations. None establishes a detection rate.

- Behavioral coverage that did not run is never a PASS. `degraded`,
  `unexercised`, and an unavailable replay are reported as themselves.
- Unavailable or unexercised screening does not itself block a prompt by
  default. Each host's controls determine how it handles explicit unsafe
  verdicts and warnings.
- The Claude Code and Gemini CLI command hooks read
  `LITTLE_CANARY_FAILURE_MODE=deny` to hold a prompt when screening is
  incomplete or unavailable. Codex can install the Claude Code hook, with
  interception subject to the trust requirement above. The OpenAI Agents
  SDK guardrail provides `on_degraded="fail_closed"`, and the Microsoft Agent
  Framework example offers `block_on_degraded=True` for checker errors
  and degraded verdicts. That option still lets a safe, non-degraded
  result through when the canary is disabled. OpenClaw, Pi, and Hermes
  Agent do not read the command-hook variable.
- A live result is bound to one backend, model digest, runtime, and
  configuration. Evidence gathered on one endpoint does not transfer to
  another.
- Document admission through Ingest requires explicit use. These host
  adapters do not automatically screen every document, tool result or
  model response.

## Re-certifying

Host versions move. To re-check a row, install the host, re-read its shipped
declarations, and update both `host-capability-matrix.json` and this page in
the same change. Do not raise a `runtime_certified` flag on manifest parsing
alone — that is the exact failure this page exists to prevent.
