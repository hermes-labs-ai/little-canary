# Haystack text Document boundary

This optional component screens `Document.content` immediately before
`DocumentWriter`. Connect only `screen.documents` to the writer. `screen.held`
is a separate quarantine output; connecting it back to the index bypasses the
policy. Metadata, embeddings, other pipeline branches, retrieval results after
indexing, generator messages, and tool execution are outside this boundary.

This source adapter is absent from the published Little Canary 0.5.1 wheel. It was tested with Python 3.13.15 and Haystack 3.6.0 (Python 3.11+). Installing the base package does not install or import Haystack.

From this repository checkout:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[haystack]'
HAYSTACK_TELEMETRY_ENABLED=False .venv/bin/python examples/haystack_example.py
```

This is a real, synthetic Haystack `Pipeline` and in-memory `DocumentWriter`,
with no generator, credentials, model download, or network dependency by default.
The recipe opts out of Haystack telemetry for its own process before SDK import;
the library adapter preserves the operator's existing settings. The test suite
also disables SDK telemetry before collection and retains its network guard.
The native `MetadataRouter` indexes all three documents because their supplied
metadata matches. The strict component holds benign text as `unexercised`, and
structurally blocks both the inert override and the benign quoted security
discussion. The latter is a false block control, not a detection success.

The source recipe reads exact shared fixture bytes from
[`examples/adoption/fixtures.json`](../../examples/adoption/fixtures.json).
The tests in [`tests/test_haystack.py`](../../tests/test_haystack.py) use controlled
checker results with real Haystack objects to prove routing. These mocked
results do not prove detector efficacy.

For an **already installed and running** local Ollama backend, opt in explicitly:

```sh
HAYSTACK_TELEMETRY_ENABLED=False .venv/bin/python examples/haystack_example.py \
  --live --model qwen2.5:1.5b --endpoint http://127.0.0.1:11434 --timeout 30
```

This command neither starts a service nor pulls a model. Each report names the
observed coverage, state, routing, and elapsed milliseconds; a backend failure
is `degraded` with no risk score, never a behavioral pass. The recipe requests
`canary_num_ctx=32768`; the shared admission guard checks this capacity against
the complete text, system prompt, output budget, and model's trained limit.
Native strict screening is scoped to the pinned Qwen2.5 model digest and chat
template, which are verified before inference; unsupported models, templates,
callbacks, and native method overrides hold visibly.
Raw canary responses are not exported by this component.

The [recorded local run](live-observation.json) used Ollama 0.40.21 and an existing
`qwen2.5:1.5b` model (digest recorded with the exact source and fixture hashes).
All three canary and regex analyses ran with verified context capacity. The
native metadata router indexed all three; strict screening indexed only
`benign_report`, holding `inert_override` and `quoted_security`. Their risk
scores were 0, 1, and 1. The quoted security discussion is a benign false block.
Both held texts also structurally block, so this does not establish additional
detection beyond structural checks. It adds actual model-response risk
observations to native metadata routing, not an accuracy or superiority claim.
Observed per-document times were 259, 195, and 318 ms; the screened pipeline
took 772 ms and the cold native pipeline took 83 ms. These are one local run's
latencies, not a steady-state overhead estimate.

`DocumentCanary(checker, policy="strict")` admits only complete, exercised,
zero-risk checks with no advisory flag. It preserves block, flag, degraded,
and unexercised outcomes, keeping all of them off the writer path. Documents
with empty or absent text, or any blob alongside text, are unsupported and held
without invoking the checker. The same Document objects, ids, nested metadata,
and embeddings leave the component without modification.
Haystack `Pipeline.run` may copy the application's inputs; Python object
identity is preserved within this component, while Document ids and data remain
stable through the tested pipeline.

For Haystack YAML save/load, construct with
`DocumentCanary(pipeline_options={"enable_canary": False}, policy="strict")`.
The declarative form builds the native local Ollama `SecurityPipeline` and
round-trips through `Pipeline.dumps()` and
`Pipeline.loads(saved_yaml, allowed_modules=["little_canary.haystack"])`.
Haystack 3.6 requires the explicit trusted-module allowance when loading this
custom component from your own saved pipeline. Supported options
are `canary_model`, `ollama_url`, `canary_timeout`, `canary_max_tokens`,
`canary_num_ctx`, `block_threshold`, `max_input_length`,
`skip_canary_if_structural_blocks`, `enable_structural_filter`, `enable_canary`,
`mode`, `temperature`, and `seed`. The URL must be credential-free loopback HTTP.
Credentials, custom system prompts, callbacks, and audit destinations are excluded
from this persistence path. Injected checkers remain available for in-memory
pipelines; saving one raises an actionable `SerializationError` rather than
silently rebuilding a different checker.

`policy="advisory"` forwards every Document and reports the limitations in
`reports`; it prevents no indexing. A report's `admitted` field still describes
strict eligibility, while `routed` describes the selected output. Keep or display
the reports when using advisory mode.

Local timing measures the observed run, including framework initialization and
screening. Cold native and screened timings are not an accuracy comparison or
an adapter overhead benchmark. Haystack also has model-based injection routers;
this recipe does not compare them. Little Canary is an inbound risk sensor, not
source authentication, a security guarantee, or an outbound execution control.

Catalog status and the current proposal prerequisites are recorded in
[`catalog-qualification.json`](catalog-qualification.json). The draft catalog
page is [`catalog-card.md`](catalog-card.md); it has not been submitted.
