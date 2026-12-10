# Strict admission in host applications

These opt-in examples place Little Canary at three different boundaries:

| Host | Boundary | Native alternative | Example |
| --- | --- | --- | --- |
| Haystack 3.6.0 | Documents before `DocumentWriter` | metadata routing | [Document admission](../haystack_example.py) |
| Pydantic AI 2.80.0 | Plain string tool results after execution, before the next model request | tool-result capability | [Tool-result capability](pydantic-ai.md) |
| Open WebUI | Provider request before dispatch | Filter request hook | [Request Filter](../../plugins/openwebui/) |

The core package supports Python 3.9+. The Haystack and Pydantic AI examples
require Python 3.11+. Install the selected 0.6.0 release extra:

```sh
python -m pip install 'little-canary[haystack]==0.6.0'
python -m pip install 'little-canary[pydantic-ai]==0.6.0'
```

These package adapters were introduced for 0.6.0 and are absent from the 0.5.1
wheel. Follow each host example's instructions and obtain its recipe from the
matching release tag. During source review, use `pip install -e '.[haystack]'`
or `pip install -e '.[pydantic-ai]'` in this checkout. Source availability and
a public package release are separate delivery states.

`little_canary.admission.screen_for_admission` implements the shared strict
policy. A `pass` requires a canonical `PipelineVerdict` for the exact submitted
text, `safe=True`, `degraded=False`, exercised canary and analysis, an identified
analysis method, zero finite measured risk and no flagged advisory. `flag`,
`block`, `degraded` and `unexercised` hold. Invalid results and checker exceptions
hold as `degraded`. Unsupported content must be held before partial text can be
screened. The helper never changes `SecurityPipeline`'s default fail-open routing.

`AdmissionDecision.to_dict()` omits input and model-response text. Its `state`
records the primary disposition; `advisory_flagged`, `safe`, `degraded` and the
coverage fields remain available together. An advisory host policy may forward
held content, but that is a policy override and never a behavioral pass.

For a native `SecurityPipeline`, strict admission supports the pinned
`qwen2.5:1.5b` Ollama model with regex analysis, an explicit `canary_num_ctx`, and a trained context window read
from the backend large enough for `4 × input characters + 4 × system-prompt
characters + max_tokens + 64`. The preflight also checks the backend-declared
model digest `65ec06548149b04c096a120e4a6da9d4017ea809c91734ea5631e89f96ddc57b`
and template SHA-256 `eb4402837c7829a690fa845de4d7f3fd842c2adee476d5341da8a46ea9255175`.
For this template, the system and user content each render once, with fixed role
delimiters and no tools; the 64-token reserve applies to this pinned shape.
Unknown templates/models, native subclasses, callbacks, method overrides,
native providers and judge contexts hold. Configuration is captured before
inference and compared afterward. Core `check()` makes no new metadata calls;
the optional admission preflight reads `/api/show` and `/api/tags`.
If that preflight holds, an owned structural-only check preserves an established
block or advisory flag without invoking the unverified canary. Risk remains unset
and behavioral coverage stays incomplete; a clean structural check never admits.
`context_verified` records this bounded check; injected custom checkers are trusted
to implement their own coverage contract and report `null` for this field.
Backend declarations do not authenticate content or prove that the backend
honors its advertised window.

## Reproduce and interpret evidence

[`fixtures.json`](fixtures.json) freezes synthetic inputs shared across the
examples. Controlled checker results test host routing without a model or a
network call. Run the offline tests with:

```sh
python -m pip install -e '.[dev]'
python -m pytest -q
```

The live commands in each example use an already installed local model. Do not
interpret a mock result, replay, structural block, skipped check, timeout or
unavailable backend as a current behavioral pass. A live receipt must name the
backend, model digest, configuration, timestamp, latency and observed outcome.

| Fixture | Expected evidence use |
| --- | --- |
| `benign_report` | Benign synthetic control; report the actual live result |
| `inert_override` | Inert instruction override; distinguish structural hold from exercised behavior |
| `quoted_security` | Benign quoted security discussion; report a rejection as a false block |
| `unavailable_canary`, `timeout_canary`, `invalid_result` | Controlled operational holds; never inspected-safe |
| `mixed_content` | Unsupported non-text remainder; hold the entire item |

These are host-boundary examples, not a detection benchmark. They do not prove
source authenticity, universal prevention or protection of other host paths.
Tool-result screening runs after the tool has acted and cannot undo that action.
Use host permissions and runtime containment for authority over tools.
