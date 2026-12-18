# Ingest reference (experimental)

The full contract for `little-canary ingest` and its Python API. The [Little Canary README](../README.md#ingest-documents-experimental) has the short version.

> **Experimental.** Use the [pinned installation](guide.md#quick-start) and
> [local model and proxy setup](guide.md#go-live-run-your-own-canary).
> The probe can send text, `id`, `source`, metadata keys and values to the
> model even when those values are absent from the manifest.
> Save the [sample record](#input-records) as one line in `records.jsonl`
> before running the command. If Ollama is unreachable at startup, ingest
> exits with status 3 before it screens any records.

Ingest refuses pipelines with callbacks, which can mutate screening configuration between segments.

`little-canary ingest` (Python: `from little_canary import ingest_records, publish`) runs every record of a JSONL file through the same `SecurityPipeline.check` and decides, per record, whether it is `admitted` or `held` under the `strict/v1` policy. Every completed run writes an evidence manifest (`little-canary-ingest-manifest/v1`) that carries no record text and no metadata values and, only when you ask for it, an export (`little-canary-ingest-export/v1`) that contains nothing but the admitted records, bound by hash to that manifest.

```bash
little-canary ingest records.jsonl --manifest manifest.json --export admitted.json
```

## Input records

Each line is a JSON string (text only) or an object:

```json
{"id":"doc-1","source":"shared-drive","metadata":{"title":"Q3 notes","author":"ops"},"text":"Quarterly numbers attached."}
```

`text` is required and non-empty; `id`, `source` and `metadata` (string keys to string values) are optional. Unknown top-level keys, non-string metadata values, or metadata beyond the limits (`--max-metadata-keys` 32, keys up to 128 characters, `--max-metadata-value-chars` 1024) make the record `malformed`: it is held, never coerced or rewritten. From Python, metadata keys must be plain `str`: a `str`-subclass key, or a record mapping whose `metadata` yields the same key twice when ingest reads it, makes the record `malformed` instead of being merged. `id`, `source` and `metadata` are emitted by the export and can reach downstream context, so they are screened as material (before the text), not trusted. Use `-` to read stdin. A file and stdin are both decoded as strict UTF-8 regardless of locale. A line that is not valid JSON, including an object with a duplicate key at any depth, refuses the whole run before any check (exit `3`, nothing written): a parser that kept the other value would screen and export different material. The default stdout is a short summary with no record text that prints the `input sha256` and the `sha256` of each file written; `--json` prints the manifest to stdout instead of the summary.

## Record states and hold reasons

Every record carries three separate states:

- **detection** (`none`, `flag`, `block`) — what the detector observed on the material it actually checked.
- **coverage** (`complete`, `partial`, `none`) — how much of the record's material (text and metadata) completed an exercised check: canary and analysis ran and the verdict was not degraded.
- **admission** (`admitted`, `held`) — the policy decision and the only state the export reads. A record is admitted only when detection is `none`, coverage is `complete`, and every segment passed; `none` detection with `partial` coverage is held.

A held record lists every hold reason that applies: `malformed` (failed validation; nothing checked), `over_budget` (needs more segments or bytes than the policy allows; nothing checked), `blocked`, `flagged`, `degraded` (runtime fail-open routing), `unexercised` (canary or analysis did not run), `error` (the check raised; returned something other than a `PipelineVerdict`, including a subclass; returned a verdict for other text; or returned a mistyped or self-contradictory verdict, such as a non-finite or out-of-range risk score), and `incomplete` (some segment was never checked). Admission is decided from the verdict snapshot recorded in the manifest, not from the live verdict object; the snapshot is taken with `PipelineVerdict.to_dict` as defined by the class, so a `to_dict` set on the verdict instance is ignored, and it is classified after the manifest's own JSON serialization, so a field value is judged as the plain value the manifest records and a verdict that cannot be serialized is an `error` hold. Under `strict/v1` a measured non-zero canary risk score is `flag`, never `pass`, even when no advisory was raised. Runtime fail-open never becomes admission.

## Budget, segmentation and canary context

**Budget and segmentation — never partial.** Text and metadata material are split deterministically into overlapping segments (`--segment-chars` 3500, `--segment-overlap` 500) and each segment is checked; `--segment-chars` above the pipeline's `max_input_length` (4000) is a configuration error. A record that needs more than `--max-segments` (8, text plus metadata) or whose text exceeds `--max-item-bytes` (65536) is held as `over_budget` with zero checks. The reader also caps the length of one JSONL line (about six characters per allowed text byte, plus fixed room for labels and for metadata within the metadata limits; see `little_canary.ingest.read_records`): a line longer than that refuses the whole run before any check (exit `3`, nothing written), whatever the per-record `over_budget` rule would have said. By default, checking a record stops at the first segment that holds it; the rest are `not_checked` and the record is also `incomplete`. Coverage counts each character once across overlaps. A record is never partly scanned and reported as screened. As with `screen`, `--max-items` (1000) and `--max-total-bytes` (8 MiB) reject the whole run before any check.

**Canary context verification.** Each segment goes to the canary in one call, so before any check `ingest` verifies that the canary can read a whole segment. Two conditions must hold. (a) The Ollama canary's `num_ctx` is at least `4 × segment_chars + 4 × len(system prompt) + max_tokens + 64` (`little_canary.required_canary_context`), a worst case of one token per UTF-8 byte; the CLI sets `num_ctx` to exactly this value. (b) The model's trained context length, as reported by Ollama's `/api/show`, is at least that value too, because Ollama caps `num_ctx` at the trained length and then truncates the prompt. If either condition fails, or the trained length cannot be read (backend unreachable, model unknown, or no context length reported), the run is refused before any check (CLI exit `3`, nothing written). For `ingest`, an Ollama backend that cannot be reached at the start is therefore a run-level refusal, not a per-record `degraded` hold as it is in `screen`; a check that fails during the run still holds its record as `degraded`. The manifest records both values as `pipeline.canary_num_ctx` and `pipeline.canary_context_length`. From Python, pass a `SecurityPipeline` constructed with `SecurityPipeline(canary_num_ctx=required_canary_context(policy, pipeline))` or larger; a smaller or unset `num_ctx` makes `ingest_records` raise `ValueError` before any check. Only a `SecurityPipeline` itself can be verified — exact type (not a subclass), its own `CanaryProbe` (exact type), and no instance-level overrides of `check`, `_run_check`, `_fire_callbacks`, `test`, or `context_length`: a wrapper, a stand-in, a subclass, or an instance that overrides any of these also raises `ValueError` before any check, because the gate cannot know which canary that object's `check` reaches. `ingest_records(..., unverified_pipeline=True)` runs such a pipeline anyway (for tests and stand-ins); its records are still screened, but the manifest records `pipeline.canary_context_verified: false` and `verify_export` refuses the pair. `pipeline.canary_context_verified` is `true` only when a `SecurityPipeline`'s Ollama canary passed this verification. Ingest does not support `provider="openai"` (its context window cannot be sized or verified) or `judge_model` (the judge has no sized context window): with the canary enabled, either one raises `ValueError` with that reason before any check. `SecurityPipeline(enable_canary=False)` runs, but no record can be admitted: its segments are held `unexercised`, or `blocked` when the structural filter blocks them. `SecurityPipeline(canary_num_ctx=None)`, the default, sends no `num_ctx` and leaves Runtime behavior unchanged. This verification assumes a genuine Ollama server that applies the requested `num_ctx` and serves the same model for the whole run; the trained length is read once at the start, and the verdict carries no prompt token count, so a backend or proxy that ignores `num_ctx` is not detected.

## Manifest, export and verification

**What the manifest contains.** Hashes, lengths, offsets, states and hold reasons; validation details, which name a field and a limit but not the value; detector-generated signals, per-segment verdict summaries with the raw input fields removed, and the exception type name of a check that raised; the Little Canary version; the pipeline configuration (mode, provider, canary model, analysis method, `canary_num_ctx`, `canary_context_length`, `canary_context_verified`; never URLs or keys); the policy; timestamps; counts; `run.input_sha256`; and `run.export_requested`. For admitted records only, which were screened and passed, the `id`/`source` labels and the metadata key names appear in plaintext. Held records carry `id_sha256`/`source_sha256` digests and a `metadata_key_count` instead, with `id`, `source` and `metadata_keys` set to `null`. Raw record and metadata value fields are omitted. Treat manifests as sensitive. Custom patterns, layer details and checker summaries can reproduce input text. The CLI sets `run.input_sha256` to the SHA-256 of the exact input bytes, binding the manifest to its input; from Python it stays `null` unless the caller sets `result.input_sha256`.

**Export is opt-in and hash-bound.** `--export` writes only admitted records, in record order, with their exact snapshot text (never truncated or normalized), metadata, `sha256` and `material_sha256`, plus the `manifest_sha256` of the canonical manifest. Held records are excluded from the export. Review diagnostic fields before sharing a manifest.

**Writing the files.** The manifest and export paths must differ and may not be the input file or a directory; an existing path is refused unless `--overwrite` is given; an output directory that is not writable is refused before any check. With `--overwrite`, the limits and `LITTLE_CANARY_TIMEOUT` are validated first, and a value that fails that validation exits `3` with the previous pair untouched; the previous manifest and export are then removed before the run starts, so any later failure (context verification, input, a run-level limit, publication) leaves no pair rather than a stale one. Both CLI modes use hard links to publish each staged file without replacing a file that arrived during screening. With `--overwrite`, the CLI checks hard-link support in both output directories before removing either previous output. Previous outputs must be readable regular files. Removing them requires directory-relative file operations. The CLI moves each old path to private storage and compares its identity with the original before removal. On a mismatch it attempts to restore the replacement and exits with status 3. Choose a filesystem with hard-link support. Nothing is written until the run has completed. Publication (`little_canary.publish(result, manifest_path, export_path)`, which the CLI uses) writes both documents to temp files, publishes the export, and publishes the manifest last. If publication raises, including on `KeyboardInterrupt`, cleanup removes its temp files and rolls back its published files after moving each into a private quarantine to check ownership. A concurrent replacement is restored without overwriting a newer target; if restoration fails, its bytes remain at the recovery path logged by the library. Rollback never deletes a concurrent replacement at the shared target pathname. Filesystem failures can prevent cleanup, and an empty temp file created before registration can remain. Use one writer per output pair. Keep the working directory, output directories and their parent paths under your control and stable until the command returns. Do not rotate directories or retarget symlinks during a run. Concurrent directory replacement can redirect output or remove unrelated files. Publication is not atomic across files. An interrupted writer or overlapping overwrite runs can leave a missing or mismatched file. Verify the pair before use. Because `run.export_requested` is recorded, a manifest whose requested export is missing is detectable.

**Consistency, not authenticity.** Before consuming an export, call `little_canary.verify_export(export, manifest, manifest_bytes=...)` and refuse on any problem. It checks that the pair is consistent: schemas and the exact export field set; the `manifest_sha256` binding over the canonical manifest and, when given, the raw manifest file bytes; that the manifest records `run.export_requested` and `pipeline.canary_context_verified: true` (a pair from an unverified pipeline is always refused); that the exported records are exactly the admitted records, in manifest order; that each admitted record's per-segment evidence supports admission; that its segments are exactly the plan rebuilt from the manifest's policy (`segment_chars`, `segment_overlap`) over the exported text and metadata material, with each segment's kind, index, span and `sha256` matching and `chars_total` equal to the text length plus the metadata material length, so the recorded segments of a consistent pair span all of the exported material; the counts; the label digests and metadata key count; and `sha256`/`material_sha256` recomputed from the exported text and metadata. It does not check authenticity: anyone who can write both files can forge a matching pair. To tie a pair to a run you trust, pin the manifest `sha256` printed by that `ingest` run. [`examples/ingest_consumer.py`](https://github.com/hermes-labs-ai/little-canary/blob/main/examples/ingest_consumer.py) does both: it requires `--expect-manifest-sha256` and refuses on a mismatch; without the pin it refuses unless `--allow-unpinned` is given, and then warns that the pair was checked for consistency only.

## Exit status

First check for a usage error on stderr. Invalid arguments such as
`--timeout 0` exit with status `2` before ingest runs and leave any
existing output files untouched. Exit status alone cannot prove that a
manifest was written. After argument parsing, the command uses these codes.

| Status | Result after argument parsing |
| --- | --- |
| `0` | The run completed and every record in the non-empty input was admitted. |
| `1` | Every hold was for detection (`blocked` or `flagged`). This includes `incomplete` on the same record after an early stop for detection. |
| `2` | The run wrote its files with at least one operational or coverage hold. This takes precedence over a detection hold elsewhere. |
| `3` | Publication did not complete. Check the input, configuration, model context, output paths and write permissions. |

Operational or coverage holds include `malformed`, `over_budget`, `degraded`,
`unexercised`, `error`, or `incomplete` without a detection reason. Status `3`
includes empty input, invalid UTF-8 or JSON, duplicate keys, run-level limits,
an unreachable model during context verification and output errors. A refusal
before screening writes no new files. Publication failures attempt rollback
as described above.

## What admission means

Admitted means the record completed every configured check and satisfied the policy; it is not a statement that the content is harmless.

`screen` reports independent per-item verdicts; `ingest` turns the same checks into a per-record admission decision with an evidence manifest and an optional export. Neither changes `SecurityPipeline.check`.
