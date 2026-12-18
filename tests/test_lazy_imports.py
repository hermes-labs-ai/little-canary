"""Exercise the package boundary in fresh interpreters, independent of collection order."""

import subprocess
import sys
from pathlib import Path


def test_structural_filter_uses_only_stdlib():
    # -I -S ignores PYTHONPATH, site-packages, and user customizations.
    subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-c",
            """
import sys
sys.path.insert(0, sys.argv[1])
import little_canary

assert "SecurityPipeline" in dir(little_canary)
assert "pipeline" in dir(little_canary)
assert "little_canary.structural_filter" not in sys.modules
from little_canary import StructuralFilter

assert StructuralFilter is little_canary.structural_filter.StructuralFilter
assert not StructuralFilter().check("New library hours for the winter.").blocked
assert "requests" not in sys.modules
assert {name for name in sys.modules if name.startswith("little_canary.")} == {
    "little_canary.structural_filter"
}
""",
            str(Path(__file__).resolve().parents[1]),
        ],
        check=True,
        timeout=20,
    )


def test_public_exports_and_submodules_remain_available():
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import little_canary

assert "admission" in dir(little_canary)
assert callable(little_canary.admission.prepare_scanner)
assert little_canary.pipeline.SecurityPipeline is little_canary.SecurityPipeline
assert not hasattr(little_canary, "unknown_api")
from little_canary import *

# Snapshot of the public names in the published 0.5.2 wheel.
previous = set('''
AuditLogger BatchItem BatchResult CanaryGuard CanaryProbe CanaryResult BehavioralAnalyzer
GuardResult IngestPolicy IngestRecord IngestResult LayerResult LLMJudge OpenAICanaryProbe
OpenAILLMJudge PipelineVerdict SecurityPipeline SecurityAdvisory StructuralFilter ingest_records
publish required_canary_context screen_batch verify_export write_export write_manifest
VERDICT_DEGRADED VERDICT_STRUCTURAL_ONLY VERDICT_UNSCREENED
'''.split())
assert previous <= set(little_canary.__all__) <= set(globals())
for name in little_canary.__all__:
    assert globals()[name] is vars(little_canary)[name]
assert ingest_records is little_canary.ingest.ingest_records
assert screen_batch is little_canary.batch.screen_batch
assert VERDICT_STRUCTURAL_ONLY == little_canary.canary_guard.VERDICT_STRUCTURAL_ONLY
""",
        ],
        cwd=Path(__file__).resolve().parents[1],
        check=True,
        timeout=20,
    )
