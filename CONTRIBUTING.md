# Contributing to Little Canary

Thank you for considering contributing to Little Canary. This document explains how to get started.

## Development Setup

```bash
# Clone the repository
git clone https://github.com/hermes-labs-ai/little-canary.git
cd little-canary

# Install in development mode with dev dependencies
pip install -e ".[dev]"

# Optional live evaluation: install Ollama using its reviewed platform
# instructions, then use a dedicated runtime before pulling/calling a model.
# Model pulls and live prompts cause network or loopback egress.
```

## Optional framework example checks

CI's `framework-examples` job checks one dependency set on Python 3.12:
FastAPI 0.162.0, Starlette 1.9.0, Pydantic 2.14.1, HTTPX 0.28.1 and
LangChain Core 1.7.0. To reproduce it in a separate Python 3.12 environment:

```bash
python -m pip install . -r requirements-framework-examples.txt
python -m pip check
python -m pytest -q tests/test_framework_examples.py tests/test_framework_examples_real.py
```

The real-framework tests use FastAPI's in-process `TestClient` and LangChain's
`RunnableLambda`/`RunnableSequence`, with injected local checker and model fakes.
They check request validation, HTTP 200/403/503 responses, advisory propagation,
and blocked/degraded inputs stopping before the downstream call. Network socket
connections are rejected during these tests; no model or provider is called.
The lightweight stub tests still run without these optional packages; the
real-framework module skips when its dependencies are absent. This job is a
bounded example contract, not a claim about every framework version, Python 3.9
framework compatibility, live detection quality, async/streaming behavior, or
production containment. The core package's dependencies and Python support are
unchanged.

## How to Contribute

### Reporting Bugs

Open a [bug report](https://github.com/hermes-labs-ai/little-canary/issues/new?template=bug_report.md) with:
- Steps to reproduce
- Expected vs actual behavior
- Your environment (OS, Python version, Ollama version, canary model)

### Suggesting Features

Open a [feature request](https://github.com/hermes-labs-ai/little-canary/issues/new?template=feature_request.md) describing the use case and proposed solution.

### Submitting Changes

1. Fork the repository
2. Create a feature branch from `main`: `git checkout -b feature/your-feature`
3. Make your changes
4. Run the offline suite and lint checks:
   ```bash
   pytest
   ruff check little_canary tests
   ```
   If detector behavior changes, also run the case-level benchmark controls on
   a dedicated model runtime after inspecting the runner's egress and output
   paths. Do not reduce the result to a rate without the evidence described in
   `benchmarks/README.md`.
5. Commit with a clear message describing what and why
6. Push to your fork and open a Pull Request

### Pull Request Guidelines

- Keep PRs focused on a single change
- Include a description of what changed and why
- If adding detection patterns, include example inputs that trigger them
- If changing scoring or mode logic, include before/after benchmark results
- Maintain Python 3.9–3.13 support (`requires-python = ">=3.9"`); the package
  metadata (`pyproject.toml` classifiers) advertises Python 3.9–3.13

### Repository Quality Gate

`.hermes/gate.toml` and `.hermes/hermes_gate_runner.py` configure the
[Hermes Gate](https://github.com/roli-lpci/hermes-gate) rail. The runner
is based on the Hermes Gate 0.1.2 repository runner, with one local preflight:
Fast checks indexed whitespace for staged files whose working copies are
missing, then holds until those copies are restored or their deletions are
staged. This prevents the upstream deletion filter from silently skipping
staged content. Retain this correction when adopting a newer runner unless
upstream fixes it, and run `tests/test_hermes_gate_runner.py`.

- **Tooling minimum.** The runner needs Python 3.11 or newer (it uses
  `tomllib`). This is separate from the library's Python 3.9+ support: CI runs
  the full gate on Python 3.12, and the runner tests skip on older interpreters.
- **What `full` runs.** `python3 .hermes/hermes_gate_runner.py full` runs only
  the `[[full]]` commands (Ruff and pytest with coverage). `fast` runs the
  `[[fast]]` commands over changed paths, including the runner itself.
- **Review and LintLang.** The `[review]` and `[lintlang]` tables are read by
  the installed `hermes-gate` CLI, not by the runner: `hermes-gate fast`
  applies LintLang to changed files matching its trigger globs, and
  `hermes-gate review` uses Gate's bundled `hermes-gate-claude-review` adapter
  with an existing Claude Code subscription login. An unavailable reviewer
  holds review acceptance. In CI, LintLang runs from
  `.github/workflows/lintlang.yml`. Maintainers verify the local reviewer in
  the Mac receipt and follow [AGENTS.md](AGENTS.md#merge-and-release-ownership).
  Contributors need no hosted review subscription.

For this maintainer review route, install the CLI from the public source commit
below in an isolated tool environment. The PyPI 0.1.7 artifact does not include
JSONL review or the Claude adapter:

```bash
uv tool install --force 'git+https://github.com/roli-lpci/hermes-gate.git@f20db03fa5f63fc8c5bc11773f4c4b71cb2b61a9'
```

Keep the tool's executable directory on `PATH` so both `hermes-gate` and
`hermes-gate-claude-review` resolve from that installation.

## Project Structure

- `little_canary/` — Core library. Changes here affect all users.
- `examples/` — Integration examples. Keep these simple and self-contained.
- `benchmarks/` — Historical harnesses and prompt datasets. Inspect egress and
  evidence limitations before running them after detection-logic changes.

## Code Style

- Use type hints on public method signatures
- Use dataclasses for data structures
- Follow existing patterns in the codebase
- Keep the single runtime dependency (`requests`) — do not add new dependencies to the core package without discussion

## Security Vulnerabilities

Do **not** open a public issue for security vulnerabilities. See [SECURITY.md](SECURITY.md) for responsible disclosure instructions.

## License

By contributing, you agree that your contributions will be licensed under the Apache 2.0 License.
