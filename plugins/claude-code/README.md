# Little Canary for Claude Code

Use `/little-canary:little-canary` to open the skill when you want help
screening untrusted text. Share the text with the host only if that is
appropriate for your data. The plugin adds instructions for requesting an
analysis. You choose when to run the local CLI and how to act on its
routing verdict and coverage status.

The CLI requires Python 3.9 or later and Little Canary 0.5.1. The skill
shows how to send one user-selected text as JSONL to the local CLI. The CLI
uses configured loopback Ollama for behavioral coverage. Report that coverage
separately from the routing verdict.

If either prerequisite is missing, see the official setup references for
[Little Canary 0.5.1](https://pypi.org/project/little-canary/0.5.1/) and
[Ollama](https://docs.ollama.com/).

With the CLI installed, run the canned offline replay:

```sh
little-canary demo --replay
```

The replay uses packaged recordings and makes no model calls. Treat
unavailable or failed coverage as its own result. Live behavioral screening requires a configured backend.
