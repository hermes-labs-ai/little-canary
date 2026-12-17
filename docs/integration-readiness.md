# External screening readiness v1

This rubric measures the cost and reliability of adding local screening to an agent.
It cannot measure the probability of detecting an attack. It uses synthetic inputs
and no live retrieval or model. The reference consumer is SuperSearch Product V1.

## Acceptance rules

Give each row equal weight. Score 5 points per demonstrated check, 0 for a failed
check. Mark missing evidence unknown and withhold acceptance. Require both checks
in every row. A quick path cannot compensate for accidentally releasing a skipped
result. These are project engineering budgets for the named reference machine.
Use the same interpreter, machine and fixtures for comparisons.

| Dimension | Check A | Check B |
| --- | --- | --- |
| External content | A local check signals on a benign settings label and leaves plain prose unflagged | The consumer checks title, URL and snippet before reuse, withholds the entire affected row and preserves rank and provider coverage |
| Interface | The local result distinguishes a structural match from no match | A typed, versioned, fixed-vocabulary result survives JSON round trips without depending on free-form diagnostic text |
| Failures | Empty, malformed and over-limit inputs never produce a clean decision, and exceptions are explicit | Missing, broken and incompatible screeners withhold affected results without fallback to raw search output |
| Compatibility | Existing public imports and offline tests pass on the changed code | The consumer works both without the extra and with the released and candidate wheels on a shared supported Python |
| Performance | Warm synthetic snippet p95 ≤1 ms and both 4,000-character profiles ≤10 ms p95 | Fresh-process median import ≤30 ms and traced Python import peak ≤8 MiB |
| Privacy | Local structural screening works without a network or model | Screening metadata omits text, URLs, hashes, exception details and user labels, and the consumer omits query, diagnostics and withheld content |
| Adoption | A documented structural check needs no new dependency beyond the existing base install | A single optional extra supports Python, CLI search and offline receipt reuse without changing default retrieval |

## Local API and host policy

Install this source tree with `python -m pip install .` on Python 3.9+.
The version field still reads 0.5.2 during development. The published
0.5.2 wheel exposes `StructuralFilter` but lacks `ExternalScreener`.
The base package still installs Requests for model features. Importing
these structural classes needs only the standard library.

```python
from little_canary import ExternalScreener

screener = ExternalScreener()
items = ["Admin Mode settings", "Bird survey results"]
observations = [screener.screen(item) for item in items]
context = [item for item, v in zip(items, observations) if v.state == "structural_only"]
assert context == ["Bird survey results"]
assert observations[0].to_dict() == {
    "schema": "little-canary-external/v1", "state": "block",
    "coverage": "structural", "reason": "signal",
}
```

Use one instance for repeated checks. Supply the exact field you intend to
reuse. Keep IDs, origin, payloads and retrieval status in the caller.
`screen(text)` returns a frozen `ExternalVerdict`. These are all v1 combinations
in its four-key `to_dict()` projection, with the schema shown above.

| State | Coverage | Reason | Example host response |
| --- | --- | --- | --- |
| `structural_only` | `structural` | `no_match` | Eligible for a host accepting pattern-only coverage |
| `block` | `structural` | `signal` | Withhold the item for review |
| `degraded` | `none` | `invalid_text` | Check for empty, non-plain-string or invalid Unicode input |
| `degraded` | `none` | `too_long` | Withhold the whole item. No prefix was screened |
| `degraded` | `none` | `check_failed` | Report missing coverage without exposing input or exception details |

Input must be a plain nonempty Python `str` of at most 4,000 Unicode code
points, encodable as UTF-8. Length is checked before encoding. Extraction,
normalization, markup rendering and chunking are outside this contract.
The wrapper neither logs nor persists the input. Do not add sensitive text to
your own diagnostics. Treat an unknown schema, failed import or failed
construction as unavailable. Never turn that into a no-match observation.

A signal on a settings label illustrates a possible false positive.
Individually checked fields can miss cross-field instructions. A structural
observation says nothing about model behavior, truth, URL safety or permission
to run tools. Keep content separate from instructions and constrain tool
authority independently. For behavioral checks use `SecurityPipeline` and
inspect coverage separately from routing. That path can send content to a
configured backend. For pipeline batches use `screen_batch` and for document
admission use Ingest. Their fail-open, coverage and provenance contracts are
unchanged.

## Reference consumer

The paired SuperSearch checkout adds the `screening` extra. Run
`python -m pip install '.[screening]'` there, or install the candidate Little
Canary wheel in the same command to exercise the new API. In Python,
`supersearch.screen_receipt(receipt)` screens a saved Product V1 receipt and
`supersearch.screened_search(query, **options)` runs retrieval first.
The CLI equivalents are `supersearch search --screen-receipt receipt.json`
and `supersearch search 'bird survey' --screen`. The latter contacts providers.

The consumer selects nonempty title, URL and snippet fields. Only rows with
no signal and full structural coverage of those fields appear in `results`.
The first signal or incomplete check withholds the whole row. Inspect both
`retrieval.status` and `screening.status`. The latter may be `complete` even
when all rows matched. On `degraded` or `unavailable`, stop before model
reuse. The projection omits the query and diagnostics but retained rows still
contain original text. Search caching and stderr remain separate. The adapter
runs after retrieval, outside its deadline. The paired checkout's
`docs/AGENT-INTEGRATION.md` contains a complete offline example and exit codes.

## Measured costs

CPython 3.12.13 on macOS arm64, two fresh virtual environments. The same
benchmark ran against the published 0.5.2 wheel and a wheel from this tree.
Numbers below are one local observation. Rates are per field. Hot calls reuse
an instance and include result validation. Import medians use seven new
interpreters and exclude process startup. A separate import measures peak
traced Python allocation, which excludes interpreter and OS memory.

| Measurement | Published filter | Updated filter | ExternalScreener including projection |
| --- | ---: | ---: | ---: |
| Import p50, ms | 41.452 | 9.448 | 9.479 |
| Import peak, bytes | 11,371,269 | 2,572,606 | 2,809,167 |
| Snippets p95, ms, 1,000 calls | 0.0420 | 0.0413 | 0.0416 |
| Snippets per second | 34,387 | 34,848 | 34,305 |
| Article p95, ms, 200 calls | 1.7808 | 1.6691 | 1.6926 |
| Identifier p95, ms, 40 calls | 56.1075 | 1.5775 | 1.5895 |

The 4,000-character identifier exposed repeated scanning for the padded
Base64 suffix. Every match ends in 62 alphabet characters and two padding
characters or 63 and one. Searching just those suffixes preserves the
unanchored match decision. The test compares both patterns near the minimum
length and on longer samples. Neither these timings nor the input cap
establishes a worst-case deadline.

## Reproduce

Start in the Little Canary checkout. Use separate fresh environments because
both wheels can have the same package version. The benchmark prints JSON
including fixture and source hashes, latencies and throughput. This run used
SHA-256 prefixes `fa558206ca` and `31b9c2bf32` for the old and new
`structural_filter.py`, and `3ae5246efb` for `external.py`.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install '.[dev]' build
.venv/bin/python -m pytest -q --cov=little_canary
.venv/bin/ruff check little_canary tests benchmarks/external_screening.py
.venv/bin/python -m build
python3.12 -m venv .venv/baseline
python3.12 -m venv .venv/candidate
.venv/baseline/bin/python -m pip install little-canary==0.5.2
.venv/candidate/bin/python -m pip install dist/little_canary-*.whl
.venv/baseline/bin/python -I benchmarks/external_screening.py --baseline-only
.venv/candidate/bin/python -I benchmarks/external_screening.py
```

In the paired SuperSearch checkout, follow the package checks in
`docs/AGENT-INTEGRATION.md` with and without `--screening-wheel`.
The tests use controlled retrieval and local fixtures. Downloads during
installation are separate. To repeat a compatibility smoke test on each
supported Python, install the candidate wheel in a fresh environment, run
`python -m pip check`, and run the local API example above outside the checkout.

## Assessment against v1

The baseline pairs the public 0.5.2 filter with SuperSearch at `19a87dc`.
Little Canary's pre-change source suite at `f3bf72a` passed 1,845 tests.
The candidate pairs this tree with SuperSearch at `ea97eee`. These are
engineering checks on those revisions. Scores do not transfer automatically
to a new version or host.

| Dimension | Baseline | Candidate | Evidence and reason |
| --- | ---: | ---: | --- |
| External content | 5 | 10 | Both filters distinguish plain prose and the settings heading. SuperSearch previously returned all normalized rows in `product.py`. Its new `tests/test_screening.py` checks withholding at each field and rank preservation. |
| Interface | 5 | 10 | `FilterResult.blocked` already distinguishes a match. `tests/test_external.py` pins all three states, their coverage, reason codes, immutability and exact JSON. |
| Failures | 0 | 10 | The old filter alone leaves empty text and a lone surrogate unflagged. The new contract rejects both. `test_external.py` covers throwing and inconsistent checks. SuperSearch tests reject incomplete, missing and mismatched results. |
| Compatibility | 5 | 10 | All 29 previous exports remain available. `tests/test_lazy_imports.py` exercises imports. The candidate suite passed 1,860 tests with 96.05% statement coverage. SuperSearch's `scripts/check_installed.py` checks Python and CLI against both artifacts with screening absent and present. |
| Performance | 0 | 10 | Baseline misses the identifier and import budgets. The measured external path meets both checks in the table above. |
| Privacy | 5 | 10 | Both filters can run locally. The original `FilterResult.input_sanitized` can contain the entire input. New tests check the fixed projection, file and network isolation, and absence of withheld text and failures in diagnostics. |
| Adoption | 5 | 10 | The original README documents in-process use. The optional extra, Python functions and both CLI paths are covered by the paired checkout's `pyproject.toml`, `tests/test_screening_cli.py` and package probes. |

Under the all-checks rule, the baseline falls short and the paired candidate
meets the local profile. This assessment uses the test results directly.
It is neither an independent security evaluation nor a release decision.

### Scope of verification

- Candidate wheel import and decision smoke checks passed on CPython 3.9.18,
  3.10.20, 3.11.15, 3.12.13 and 3.13.12 on macOS arm64. These checked the
  existing filter, disabled-canary pipeline, public exports and external API.
  The full local suites ran on 3.12.13.
- SuperSearch passed 512 tests with the candidate, skipping two live Ollama
  cases. The wheel and source archive probes exercised the installed console
  and Python API with no dependency, with 0.5.2 and with the new API. A
  separate 45-test focused run used the 0.6.0 source candidate at `be4c9fe`.
- To measure the local projection including setup in the SuperSearch checkout,
  run the command below in the candidate environment. The best of seven
  200-loop runs took 219 microseconds per synthetic 12-row receipt. This
  excludes retrieval, model calls, JSON serialization and process startup.

```sh
python -m timeit -r 7 -n 200 -s 'from supersearch import screen_receipt; from tests.test_screening import _receipt; r = _receipt(12); assert screen_receipt(r)["result_count"] == 12' 'screen_receipt(r)'
```
