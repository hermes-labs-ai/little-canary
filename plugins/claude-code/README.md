# Little Canary for Claude Code

Use `/little-canary:little-canary` to open the skill when you want help
screening untrusted text. Share the text with the host only if that is
appropriate for your data. The plugin adds instructions for requesting an
analysis. You choose when to run the local CLI and how to act on its
routing verdict and coverage status.

The CLI requires Python 3.9 or later and Little Canary 0.5.1. With uv
installed, run the packaged offline replay:

```sh
uvx --from little-canary==0.5.1 little-canary demo --replay
```

Fetching the package may require network access. The replay uses packaged
recordings and makes no model calls. Treat unavailable or failed coverage
as its own result. Live behavioral screening requires a configured backend.
