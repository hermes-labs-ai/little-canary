# A research inbox with a human checkpoint

Which latency changes belong in this week's brief? The fastest result in
this four-record example has a note that trips a structural screen. A
second record lacks a note. Neither belongs in the digest.

OpenClaw's [Lobster tool](https://docs.openclaw.ai/tools/lobster) runs
`brief.lobster`. The first step checks each synthetic note locally with
Little Canary 0.6.0. The workflow pauses with study IDs, measurements and
exclusion reasons. Approving resumes from that snapshot. Declining stops
without a digest. No note text is included in the review data.

## Run the example

Use Node 24.16+ within the Node 24 series, npm and Python 3.10+ on Linux
or macOS. Run these commands
from this folder in an isolated checkout. Lobster uses the interpreter
in `.venv` for both workflow steps.

```sh
python3 -m venv .venv
./.venv/bin/python3 -m pip install little-canary==0.6.0
npm install --ignore-scripts --no-audit --no-fund
./.venv/bin/python3 -m unittest -v
node run.mjs
```

Use `node run.mjs --test` to exercise both decisions against the supplied
fixture with simulated approval. The harness registers the official tool
locally and calls its run and resume operations. No live chat account,
gateway, model, key or external delivery is needed. Keep the fixture
unchanged for these assertions.

To run the workflow through an OpenClaw gateway, [enable Lobster and allow
its tool](https://docs.openclaw.ai/tools/lobster#enable). Start the gateway in
the repository root and set up `.venv` in the example directory as above.

```json
{"action":"run","cwd":"examples/openclaw_research_inbox","pipeline":"./brief.lobster"}
```

Review the returned items, then use the tool's resume action with the same
`cwd`, the returned token and your decision.
Keep the token private. Only run a workflow file you have reviewed.

## Read the result

A17 went from 420 to 315 ms (−25%). D08 went from 250 to 295 ms (+18%).
B42 matched a pattern. C03 had no usable text. The measurements are
illustrative. Only the note field is screened. A structural check can miss
an instruction or flag a quotation. It never certifies trust. A human
decides whether the two bounded numeric records may be summarized.

This sample uses a local fixture and no external actions. The approval
is a workflow decision, not a system security boundary. The Python
functions can also be invoked directly for testing.
