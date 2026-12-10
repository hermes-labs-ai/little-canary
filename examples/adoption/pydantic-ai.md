# Pydantic AI: plain-text tool results

`LittleCanaryCapability` uses the released `AbstractCapability.after_tool_execute`
hook in **pydantic-ai-slim 2.80.0**, on Python 3.11 or newer. The native adapter
does not require Pydantic AI Harness. The adapter is introduced in Little Canary
0.6.0 and is absent from the 0.5.1 package.

Install the release extra and obtain the recipe from the matching tag:

```sh
git clone --branch v0.6.0 https://github.com/hermes-labs-ai/little-canary.git
cd little-canary
python -m pip install 'little-canary[pydantic-ai]==0.6.0'
python examples/pydantic_ai_example.py
python examples/pydantic_ai_example.py --case quoted_security
python examples/pydantic_ai_example.py --policy advisory
```

During source review, use `python -m pip install -e '.[pydantic-ai]'` in the
existing checkout instead of the release install.

The default example uses a real Pydantic AI `TestModel` and the actual Little
Canary structural pipeline, with no network calls. Benign text is held as
`unexercised`: structural-only screening cannot earn behavioral admission.
The benign quoted-security fixture is structurally blocked, an observed false
block. Neither result is a behavioral success. `--live` uses the existing
local Canary backend configured by `SecurityPipeline`; it does not install or
pull a model. A live backend may pass, flag, block, or degrade; inspect the
receipt rather than assuming success. The downstream model remains `TestModel`.

For an application with an existing configured checker and Pydantic AI agent:

```python
from pydantic_ai import Agent
from little_canary.pydantic_ai import LittleCanaryCapability

agent = Agent(
    model,
    tools=[retrieve_plain_text],
    capabilities=[LittleCanaryCapability(checker, on_result=record_screening)],
)
```

`checker` exposes `check(text) -> PipelineVerdict` or is callable with that
contract. `on_result` is an optional synchronous callback receiving response-free
metadata. `CanaryToolResultHeld` carries the same screening record; let it abort
or handle it as a hold. Do not retry the run without this capability.
Observer failures raise `CanaryScreeningCallbackError`, with a response-free
message, and abort the run. An observer's host retry or deferral exception cannot
cause another model request or repeat the originating tool.

| Decision | Strict (default) | Explicit `policy="advisory"` |
| --- | --- | --- |
| Complete exercised clean, zero risk | Admit | Admit |
| `flag` or `block` | Hold | Allow with state warning |
| `degraded`, timeout, unavailable, invalid result | Hold | Allow with state warning |
| `unexercised`, skipped, structural only, empty text | Hold | Allow with state warning |
| Unsupported or mixed result | Hold entire result | Allow unchanged with application warning |

The strict policy is an opt-in application boundary. It does not change Little
Canary's core fail-open defaults. Advisory string results contain a visible
state prefix, and all non-admitted advisory results emit a logger warning.
The callback preserves the decision separately from routing; advisory routing
never changes a `degraded` or `unexercised` decision to `pass`.

For a direct `SecurityPipeline` instance or its bound `check` method, complete
admission also requires a positive explicit Ollama `canary_num_ctx` large enough
for a conservative whole-input budget, plus verification of the model's trained
context capacity. Missing or insufficient context evidence yields `unexercised`;
the core pipeline defaults remain unchanged. The live example sets 4096 tokens
for these short fixtures. Size production inputs separately. Native OpenAI
provider or LLM-judge context is not verified by this adapter. Custom injected
checkers are trusted to report their own whole-input coverage contract and show
`context_verified=null`; this is not source authentication or proof that a
remote backend honors its advertised context window.

Only bare `str` results from ordinary function tools are covered. `ToolReturn`
wrappers, dictionaries, lists, images, and other structured or multimodal
results are unsupported; the adapter never stringifies or partially extracts
them. Under strict policy, the next model request and later tool dispatch do
not run after a hold. The originating tool has **already executed**, and sibling
tools may already be executing: its side effects cannot be rolled back here.
This adapter does not inspect user prompts, history, tool arguments, provider
native tools, output tools, final outputs, or streamed model parts. Other
capabilities that bypass execution hooks or replace results after this hook can
invalidate the boundary. Qualify each composition separately. Tool result text
is not authentication, permission, runtime containment, or a security guarantee.

## Verification and Harness qualification

`tests/test_pydantic_ai.py` exercises the installed host with `TestModel` and
`FunctionModel`. Controlled checker verdicts prove host routing only. Tests
count actual requests, output processing, and a later synthetic tool execution;
held results leave the originating tool count at one and the downstream count
at zero. Separate frozen fixtures include actual offline structural checks,
plus unavailable, timeout, malformed, and mixed-result controls. These mocks
do not claim current live Canary effectiveness.

Pydantic AI Harness **0.80.0** is separately released and requires exactly
`pydantic-ai-slim==2.80.0`. Its `ToolGuardrail(result_guard=...)` receives a
`ToolResultInfo`, which may contain a `ToolReturn` wrapper. Its own `block`
handling can replace a tool result and let the agent continue; a hard exception
is required to assert whole-run abortion. Harness `InputGuardrail` has different
prompt/history and parallel-request semantics. This native adapter makes no
Harness input-guardrail, stream, or wrapper-coverage claim.

Official sources checked on 2026-12-10:

- [Custom capability tool hooks](https://pydantic.dev/docs/ai/capabilities/custom/#tool-hooks)
- [Harness guardrails](https://pydantic.dev/docs/ai/harness/guardrails/)
- [Third-party capability catalog](https://pydantic.dev/docs/ai/capabilities/third-party/)
- [Catalog PR #16873](https://github.com/pydantic/pydantic-ai/pull/16873)

Catalog status: qualification only, no submission. Little Canary 0.5.1 is
released on PyPI, but its wheel does not include this adapter. A catalog patch
must wait for a released install that includes this capability and a verification
against that exact artifact. No accepted listing or external use is claimed.
