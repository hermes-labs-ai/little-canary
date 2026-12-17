# How well does Little Canary work?

Short version: we publish our corpora and our method, not a detection-rate headline.
Our [benchmarks guide](https://github.com/hermes-labs-ai/little-canary/blob/main/benchmarks/README.md)
states the claim boundary explicitly — a historical aggregate rate was withdrawn when a
rerun didn't reproduce it, and we won't publish a new percentage without a frozen,
preregistered evaluation. We'd rather you know the edges than find them in production.

What we stand behind today:

| Corpus | Contents | What it's for |
| --- | --- | --- |
| `prompts.json` | 160 attacks + 20 safe/mixed cases | Structural decision vector, adversarial case selection |
| `prompts_fp_realistic.json` | 40 benign hard negatives | Case-by-case false-positive investigation |
| `jailbench_injection_cases.json` | 5 embedded-injection attacks + 5 matched benign controls | Regression probe (report positives and controls separately, never pooled) |

For a small, offline starting point, compare the [packaged replay](guide.md#quick-start) with the [separate experiment that reproduced a miss](../examples/schema_probe/README.md). Check a proposed improvement against the harmless receipt too. A rule that flags both needs further investigation.

Run these commands from a source checkout with the [benchmark requirements](../benchmarks/README.md). The second command needs a running local Ollama server and the named model.

```sh
python3 benchmarks/red_team_runner.py --corpus jailbench-injection --mode structural-only --headless --output /tmp/jailbench-structural.jsonl
python3 benchmarks/red_team_runner.py --corpus jailbench-injection --mode pipeline --model qwen2.5:1.5b --timeout 30 --headless --output /tmp/jailbench-pipeline.jsonl
```

## External evidence: decision-model gates

Independent researcher Juraj Bednář benchmarked prompt-injection gates built on
*decision models* — a related but different mechanism from the canary probe.
(His gate asks a decision model two questions about extracted text; the canary
probe watches a powerless model's behavior.) **His numbers are not Little
Canary's numbers.** They are the closest public measurement of the
model-judgment layer, cited here so you can judge the approach class, not this
product.

| Detector | Test AUC | Caught¹ | Test false positives |
| --- | --- | --- | --- |
| Jev (cloud decision model) | 0.981 | 88.9% | 3.5% |
| Nimble 9B, 4-bit (local via Ollama) | 0.927 | 80.6% | 3.5% |

¹ Thresholds fitted on the dev split at 2% false positives. 718 test items
(433 attacks): BIPIA emails, deepset injections, Gandalf attempts, 300 Nostr
posts + 10 web pages as benign, hidden-attack carriers paired against benign
twins. Cloud model: ~0.5 s/message, ~$0.035/1,000 scans. The author cautions the
benchmark is exploratory rather than a clean held-out evaluation — read it as
directional, the way we do.
Source: [A prompt-injection gate for my AI agent](https://juraj.bednar.io/en/blog-en/2026/09/28/a-prompt-injection-gate-for-my-ai-agent-what-worked-what-didnt-and-the-benchmark/)
Disclosure: Hermes Labs uses Jev in its own lab work; the benchmark above is independent.

## Where it misses

The [schema probe](../examples/schema_probe/README.md) records one attack that structural filtering missed and the behavioral layer caught, and one original schema-shaped attack that both layers missed. Replay it offline with three repeats and clean controls.
