"""
little_canary - Sacrificial LLM Instances as Behavioral Probes for Prompt Injection Detection

The Canary Architecture uses a small, application-powerless language model as a
sacrificial victim rather than a classifier. Raw user input is sent to a model
that Little Canary gives no tools, application credentials, or output execution.
The canary's behavioral response is analyzed for compromise residue.

Repeatability controls, decode-then-recheck structural filter,
three deployment modes (block, advisory, full).

Author: Hermes Labs
License: Apache-2.0
"""

from importlib import import_module as _import_module
from typing import TYPE_CHECKING

__version__ = "0.6.0"
__author__ = "Roli Bosch"

__all__ = [
    "AuditLogger",
    "BatchItem",
    "BatchResult",
    "CanaryGuard",
    "CanaryProbe",
    "CanaryResult",
    "BehavioralAnalyzer",
    "ExternalScreener",
    "ExternalVerdict",
    "GuardResult",
    "IngestPolicy",
    "IngestRecord",
    "IngestResult",
    "LayerResult",
    "LLMJudge",
    "OpenAICanaryProbe",
    "OpenAILLMJudge",
    "PipelineVerdict",
    "SecurityPipeline",
    "SecurityAdvisory",
    "StructuralFilter",
    "ingest_records",
    "publish",
    "required_canary_context",
    "screen_batch",
    "verify_export",
    "write_export",
    "write_manifest",
    "VERDICT_DEGRADED",
    "VERDICT_STRUCTURAL_ONLY",
    "VERDICT_UNSCREENED",
]

# Keep the typed API visible without loading the HTTP client or model providers
# for callers that only need local structural checks.
if TYPE_CHECKING:
    from . import admission as admission
    from .analyzer import BehavioralAnalyzer
    from .audit_logger import AuditLogger
    from .batch import BatchItem, BatchResult, screen_batch
    from .canary import CanaryProbe, CanaryResult
    from .canary_guard import (
        VERDICT_DEGRADED,
        VERDICT_STRUCTURAL_ONLY,
        VERDICT_UNSCREENED,
        CanaryGuard,
        GuardResult,
    )
    from .external import ExternalScreener, ExternalVerdict
    from .ingest import (
        IngestPolicy,
        IngestRecord,
        IngestResult,
        ingest_records,
        publish,
        required_canary_context,
        verify_export,
        write_export,
        write_manifest,
    )
    from .judge import LLMJudge
    from .openai_provider import OpenAICanaryProbe, OpenAILLMJudge
    from .pipeline import LayerResult, PipelineVerdict, SecurityAdvisory, SecurityPipeline
    from .structural_filter import StructuralFilter

else:
    _EXPORTS = {
        "AuditLogger": "audit_logger",
        "BatchItem": "batch",
        "BatchResult": "batch",
        "CanaryGuard": "canary_guard",
        "CanaryProbe": "canary",
        "CanaryResult": "canary",
        "BehavioralAnalyzer": "analyzer",
        "ExternalScreener": "external",
        "ExternalVerdict": "external",
        "GuardResult": "canary_guard",
        "IngestPolicy": "ingest",
        "IngestRecord": "ingest",
        "IngestResult": "ingest",
        "LayerResult": "pipeline",
        "LLMJudge": "judge",
        "OpenAICanaryProbe": "openai_provider",
        "OpenAILLMJudge": "openai_provider",
        "PipelineVerdict": "pipeline",
        "SecurityPipeline": "pipeline",
        "SecurityAdvisory": "pipeline",
        "StructuralFilter": "structural_filter",
        "ingest_records": "ingest",
        "publish": "ingest",
        "required_canary_context": "ingest",
        "screen_batch": "batch",
        "verify_export": "ingest",
        "write_export": "ingest",
        "write_manifest": "ingest",
        "VERDICT_DEGRADED": "canary_guard",
        "VERDICT_STRUCTURAL_ONLY": "canary_guard",
        "VERDICT_UNSCREENED": "canary_guard",
    }

    _SUBMODULES = frozenset(_EXPORTS.values()) | {"admission"}

    def __dir__() -> list[str]:
        return sorted(set(globals()).union(_EXPORTS, _SUBMODULES))

    def __getattr__(name: str):
        # Direct submodule attributes (e.g. little_canary.pipeline) were also
        # available after importing the original eager package.
        if name in _SUBMODULES:
            return _import_module(f".{name}", __name__)
        if name not in _EXPORTS:
            raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
        value = getattr(_import_module(f".{_EXPORTS[name]}", __name__), name)
        globals()[name] = value
        return value
