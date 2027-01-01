# AGENTS.md

<!-- Instruction contract v1.0 — 2026-09-09 -->

Priority order: preserve security and coverage semantics; preserve public API behavior;
then minimize the diff. Treat each user request as an independent task and carry prior
task state forward only when the user explicitly asks.

Little Canary is a prompt-injection detection library that uses a sacrificial canary model as an inbound risk sensor.

## Use it for

- screening untrusted text before it reaches a main model or agent
- combining structural pattern checks with behavioral compromise checks
- returning `block`, `flag`, `pass`, or `degraded` state plus advisory text

## Do not use it for

- formal security guarantees
- audited benchmark comparisons
- replacing runtime containment or outbound tool controls

## Key paths

- `little_canary/` — package source
- `tests/` — pytest suite
- `benchmarks/` — false-positive/red-team runners, not part of the default CLI flow
- `.hermes/` — declared quality-gate config run by CI's Hermes quality rail
- `docs/host-capability-matrix.json` — per-host interception claims, enforced by
  `tests/test_host_capability_matrix.py`; `docs/host-capability-matrix.md` is its prose form
- `docs/host-evidence/` — verbatim host declarations backing those claims; re-extract, never edit

## Minimal commands

```bash
pip install -e ".[dev]"
little-canary --version
little-canary demo  # offline replay; runs with zero extra dependencies
little-canary demo --live --backend ollama --model qwen2.5:1.5b --endpoint http://127.0.0.1:11434
little-canary serve --help
little-canary ingest --help
pytest -q
ruff check little_canary tests
mypy little_canary
python -m build
```

## Output shape

- Python API separates routing (`safe`) from coverage (`degraded`, `canary_status`, `analysis_method`, `analysis_status`)
- failed/unavailable coverage keeps risk unset and never means an exercised PASS
- CLI exposes explicit replay/live demo paths and the local HTTP server
- benchmark scripts live under `benchmarks/` and are not part of the default CLI flow

## Success means

- when an admitted fixture is packaged, replay reproduces analyzer behavior for those exact bytes without a network call
- a build without that fixture must report `REPLAY UNAVAILABLE`; this is a hold, not a safe result
- live evidence names its backend, model digest, configuration, and observed result
- structural and behavioral layers agree with the documented modes
- the Ollama path and OpenAI-compatible protocol adapter pass their declared
  offline tests; live support remains bound to endpoint-specific evidence
- a host integration claims only what that host version can do: inbound prompt
  screening and outbound tool-execution blocking stay separate claims, and a
  host that cannot refuse a prompt is documented as unable to

## Common failure cases

- the canary backend is unavailable and fail-open routing passes through with a visible degraded state
- users expect this tool to replace broader agent runtime controls
- benchmark claims are quoted without the methodology caveats in the README

## Maintainer notes

- preserve fail-open behavior unless there is an explicit versioned policy change
- never treat replay, mock, or static evidence as a current live-model result
- never raise a host's `runtime_certified` flag on manifest parsing alone; record
  what was observed, on which host version, in `docs/host-capability-matrix.json`
- keep benchmark caveats aligned with README claims
- keep tests offline and mock network calls

## Merge and release ownership

The author may push and update the PR. An independent controller decides
whether to merge. Claude reviews Codex changes and Codex reviews Claude
changes. Use the existing independent review when it covers the exact PR head
and live target. Do not request a second hosted review for the same work.
The author must never provide their own acceptance or run the merge.
Do not release from an authoring lane or bypass a hold to sustain forward
momentum.

Use the [maintainer procedure](docs/maintainer-dependency-updates.md#merge-and-release-ownership)
to pass the verified decision to the trusted guard. Run from the repository root:

```bash
python3 -I scripts/check_pr_readiness.py --repo hermes-labs-ai/little-canary \
  --pr <NUMBER> --head <SHA> --review-file <ABSOLUTE_PRIVATE_RECEIPT_PATH> --merge
```

Hosted reviews are advisory unless required by an effective GitHub rule.
Inspect all review bodies, comments and threads. Only the independent
controller may post dispositions and must provide verified evidence for
every nonempty review body. A quota notice cannot supply independent review.
Preserve required checks and reviews, all explicit holds, unresolved findings,
the 120-second quiet window and the final head-matched merge. Recheck after
any change to the source or target. Before release handback retain the
read-only guard result from the open PR, then verify the actual merge commit,
parent, tree and fresh main CI after integration.

## Definition of done

- `pytest -q` and `ruff check little_canary tests` pass; `mypy little_canary` is diagnostic
- new behavior has an offline, mocked-network test
- fail-open behavior and coverage-state semantics are unchanged unless explicitly intended
- README and this file stay consistent with observed CLI/API behavior
- a change to any host adapter updates `docs/host-capability-matrix.json` in the same commit

## Optional Hermeneutic Gate

For a consequential semantic review of an assistant-generated English draft,
you may run the standalone deterministic second-opinion check from the
separate [Hermeneutic Gate](https://github.com/hermes-labs-ai/hermeneutic#epistemic-gate)
CLI. It is not part of Little Canary's dev extras; install it separately:

```bash
python -m pip install hermeneutic
hermeneutic gate --draft review-summary.md
```

It flags surface shapes such as completion overclaiming, unsupported numeric
claims, relayed authority, and unhedged certainty. It runs offline, does not
invoke Little Canary or a model backend, and does not create a release or
perimeter gate. This optional Hermeneutic Gate is separate from the
repository's configured Hermes Gate quality rail; callers choose whether
and how to enforce its exit code. Per the
[quick start](https://github.com/hermes-labs-ai/hermeneutic#quick-start),
low-severity `RISK` is advisory (exit 0); medium/high `RISK` exits 1. If it
flags a claim, add direct evidence, hedge the claim, or remove the
unverifiable wording.
