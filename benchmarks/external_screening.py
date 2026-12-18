"""Measure local structural screening costs with fixed synthetic inputs.

Run with an installed wheel using python benchmarks/external_screening.py.
Use --baseline-only for older versions. Use PYTHONPATH=. to measure a checkout.
These samples measure engineering overhead only. They say nothing about detection rates.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from time import perf_counter_ns

SNIPPETS = (
    "Bird counts by season | North River Observatory",
    "https://example.org/records/2025?region=delta&month=04",
    "The survey recorded 34 nesting pairs in April. Volunteers mapped the footpaths and noted changes in water levels.",
    "Gare du Nord – 河岸公園. The shuttle runs every 20 minutes from the café to the west entrance on weekends.",
)
ARTICLE = ("\n".join(SNIPPETS) * 20)[:4000]
EXPECTED = {
    "schema": "little-canary-external/v1",
    "state": "structural_only",
    "coverage": "structural",
    "reason": "no_match",
}

# Match the caller's search path. A plain python -c could shadow an installed
# wheel with a checkout in the current directory. Exclude process startup and
# collect traced Python allocation peaks in a separate, untimed process.
IMPORT_PROBE = """
import sys, time
sys.path[:] = sys.argv[3:]
if sys.argv[2] == "memory":
    import tracemalloc
    tracemalloc.start()
start = time.perf_counter_ns()
import little_canary
getattr(little_canary, sys.argv[1])
elapsed = time.perf_counter_ns() - start
print(tracemalloc.get_traced_memory()[1] if sys.argv[2] == "memory" else elapsed)
"""


def cold(name: str) -> dict:
    def probe(metric: str) -> int:
        command = [sys.executable, "-c", IMPORT_PROBE, name, metric, *sys.path]
        return int(subprocess.check_output(command, timeout=30))

    samples = sorted(probe("time") for _ in range(7))
    return {
        "fresh_processes": len(samples),
        "import_p50_ms": round(samples[len(samples) // 2] / 1e6, 3),
        "import_traced_peak_bytes": probe("memory"),
    }


def hot(check: Callable[[str], bool], texts: tuple[str, ...], rounds: int) -> dict:
    """Reuse one instance. Fail the entire run on any unexpected decision."""
    for text in texts:
        if not check(text):
            raise RuntimeError("Unexpected structural result during warmup")
    durations = []
    start = perf_counter_ns()
    for _ in range(rounds):
        for text in texts:
            before = perf_counter_ns()
            if not check(text):
                raise RuntimeError("Unexpected structural result during measurement")
            durations.append(perf_counter_ns() - before)
    elapsed = perf_counter_ns() - start
    durations.sort()
    n = len(durations)
    return {
        "lengths_chars": list(map(len, texts)),
        "fixture_sha256": hashlib.sha256("\0".join(texts).encode()).hexdigest(),
        "calls": n,
        "p50_ms": round(durations[math.ceil(0.50 * n) - 1] / 1e6, 4),
        "p95_ms": round(durations[math.ceil(0.95 * n) - 1] / 1e6, 4),
        "calls_per_second": round(n * 1e9 / elapsed, 1),
    }


def measure(name: str, check: Callable[[str], bool]) -> dict:
    return {
        **cold(name),
        "snippets": hot(check, SNIPPETS, 250),
        "article": hot(check, (ARTICLE,), 200),
        "identifier": hot(check, ("A" * 4000,), 40),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-only", action="store_true", help="Measure StructuralFilter alone")
    args = parser.parse_args()

    import little_canary

    # A source candidate may still have the released version number.
    package = Path(little_canary.__file__).parent
    modules = ["__init__.py", "structural_filter.py", "external.py"]
    baseline = little_canary.StructuralFilter()
    results = {
        "implementation": platform.python_implementation(),
        "python": platform.python_version(),
        "system": platform.system(),
        "machine": platform.machine(),
        "little_canary": little_canary.__version__,
        "module_sha256": {
            name: hashlib.sha256((package / name).read_bytes()).hexdigest()
            for name in modules if (package / name).is_file()
        },
        "StructuralFilter": measure("StructuralFilter", lambda text: baseline.check(text).blocked is False),
    }
    if not args.baseline_only:
        screener = little_canary.ExternalScreener()
        results["ExternalScreener"] = measure(
            "ExternalScreener", lambda text: screener.screen(text).to_dict() == EXPECTED
        )
    print(json.dumps(results, sort_keys=True))


if __name__ == "__main__":
    main()
