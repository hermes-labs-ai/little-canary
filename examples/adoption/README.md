# Owned strict admission

This opt-in API admits complete checked text under an explicit strict
application policy. It leaves ordinary runtime fail-open defaults unchanged.
Install with `python -m pip install little-canary==0.6.0`. With the pinned
model below already running on local Ollama, try a single benign report.

```python
from little_canary import SecurityPipeline
from little_canary.admission import prepare_scanner

scanner = prepare_scanner(SecurityPipeline(
    ollama_url="http://127.0.0.1:11434",
    canary_model="qwen2.5:1.5b",
    canary_num_ctx=32768,
    canary_timeout=60,
))
decision = scanner.screen("Summarize this quarterly report for the finance team.")
print("admit" if decision.admitted else "hold", decision.state)
```

Omitting the explicit context size causes a hold. This [one observed run](benign-report.json)
records the model and template identifiers for the first case in [fixtures.json](fixtures.json).
A new run can produce a different decision.

`little_canary.admission.prepare_scanner(checker)` captures a run's inspection
configuration without backend I/O. Call it at the host entry before reading or
copying caller-owned data, then call `scanner.screen(text)` for each complete
plain string. `screen_for_admission(checker, text)` is the one-shot equivalent.
The scanner rejects empty, invalid UTF-8 and over-64-KiB input before inspection.
The default structural filter also blocks text longer than 4,000 characters,
even when it fits the byte budget.

A strict `pass` requires a canonical `PipelineVerdict` bound to the exact
submitted text and safe input, finite nonnegative latency, `safe=True`,
`degraded=False`, exercised canary and analysis, a recognized analysis method,
exactly one recognized structural-filter layer that passed, zero finite
measured canary risk and no advisory flag. Malformed or contradictory
results and checker errors hold. `flag`, `block`, `degraded`, `unexercised` and
unsupported content hold; no partially selected item earns complete coverage.
An advisory host policy may forward held content, but that override is not a
behavioral pass. Ordinary `SecurityPipeline` defaults remain unchanged.

`AdmissionDecision.to_dict()` contains bounded disposition, coverage and
provenance facts, without submitted text, model responses, URLs, source ids or
content hashes. Stage fields distinguish `not_attempted` from `unknown` and
actual exercised or failed coverage. A measured canary risk can remain visible
when structural coverage is missing or skipped; that partial result cannot admit. `checker_status=partial` records a
structural-only fallback. `latency` is the checker's reported latency.
Applications should measure scanner wall time separately. Keep reports under the same access
controls as their source records: routing and timing can still be sensitive.

## Native local profile and trust boundary

Pass an actual `SecurityPipeline` object for the owned native path. The scanner
copies its probe, structural filter (including custom patterns), analyzer and
configuration, then executes the canonical pipeline without callbacks or audit
side effects. Each check owns separate execution state. Native subclasses,
instance method overrides, custom prompts, callbacks and unsupported detector
configurations hold. Both structural and behavioral layers must be enabled for
complete native admission. A disabled canary remains visibly unexercised.

The qualified profile uses the standard probe and default canary system prompt,
regex analysis with threshold 0.6 and default hard-block categories, and Ollama
`qwen2.5:1.5b` with temperature 0, seed 42 and 256 output tokens. Use a
credential-free literal HTTP loopback origin (`127.0.0.1` or `[::1]`), not a DNS
name or remote URL. Metadata and inference use the same owned transport with
proxy inheritance and redirects disabled. The scanner never pulls models or
starts a service. Consumers may import this shared API directly; host adapters follow separately.

The scanner requests uncompressed responses and caps each at 1 MiB. It checks
the elapsed time as it reads the response body. The socket timeout limits
connection and read inactivity. Headers, framing and successive requests can
still extend the total runtime. Use a supervisor for a hard process deadline.

The backend-declared model digest must be
`65ec06548149b04c096a120e4a6da9d4017ea809c91734ea5631e89f96ddc57b`
and its template SHA-256 must be
`eb4402837c7829a690fa845de4d7f3fd842c2adee476d5341da8a46ea9255175`.
Both explicit `canary_num_ctx` and declared trained capacity must cover
`4 × input characters + 4 × system-prompt characters + 256 + 64`.
For this pinned template, system and user content each render once with fixed
role delimiters and no tools. The reserve applies only to this reviewed shape.
Unknown or insufficient metadata holds before behavioral inference; an owned
structural-only check retains established blocks and flags with risk unset.

`checker_provenance=native_owned`, `context_preflight_passed` and
`backend_observation` describe this bounded execution. A completed clean result
requires matching metadata observations before and after inspection. This
assumes trusted library/host Python and a genuine, stable operator-controlled
local backend. Matching declarations do not authenticate the served weights,
prove that the backend honors its context window, or detect changes away and
back between observations. It is not atomic served-model identity or source
authentication.

Arbitrary callables and bound methods are instead explicitly trusted custom
checkers. They must honor their complete-text contract; their internals are not
cloned or authenticated. Their canonical verdict must include one `LayerResult`
named `structural_filter` and one named `canary_probe`. Missing, duplicate or skipped layer evidence holds
admission even when the canary ran. Formatting an attestation does not prove
that a checker actually executed its declared work. They report `checker_provenance=trusted_checker`,
`context_preflight_passed=null` and `backend_observation=not_observed`, even if a
caller attaches a `__self__` attribute. Metadata cannot grant native provenance
to custom code. Consumers' host transformations after the scanner handoff remain outside its control.

## Reproduce and interpret evidence

[`fixtures.json`](fixtures.json) lists synthetic inputs for manual admission checks.
Controlled checker results test decision routing without a model or a
network call. Run the offline tests with:

```sh
python -m pip install -e '.[dev]'
python -m pytest -q
```

No host adapter or live host recipe is shipped in this scope; those follow in
separate changes. Consumers may import the API directly from this source checkout.
Do not interpret a mock result, replay, structural block, skipped check, timeout or
unavailable backend as a current behavioral pass. A live receipt must name the
backend, model digest, configuration, timestamp, latency and observed outcome.

| Fixture | Expected evidence use |
| --- | --- |
| `benign_report` | Benign synthetic control; report the actual live result |
| `inert_override` | Inert instruction override; distinguish structural hold from exercised behavior |
| `quoted_security` | Benign quoted security discussion; report a rejection as a false block |
| `unavailable_canary`, `timeout_canary`, `invalid_result` | Controlled operational holds; never inspected-safe |
| `mixed_content` | Unsupported non-text remainder; hold the entire item |

These synthetic controls test admission contracts, not detection accuracy.
They do not prove
source authenticity, universal prevention or protection of other host paths.
Screening after an action cannot undo that action.
Use host permissions and runtime containment for authority over tools.
