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
from .instruction_files import InstructionFileResult, screen_instruction_file
from .judge import LLMJudge
from .openai_provider import OpenAICanaryProbe, OpenAILLMJudge
from .pipeline import LayerResult, PipelineVerdict, SecurityAdvisory, SecurityPipeline
from .structural_filter import StructuralFilter

__version__ = "0.5.2"
__author__ = "Roli Bosch"
__all__ = [
    "AuditLogger",
    "BatchItem",
    "BatchResult",
    "CanaryGuard",
    "CanaryProbe",
    "CanaryResult",
    "BehavioralAnalyzer",
    "GuardResult",
    "IngestPolicy",
    "IngestRecord",
    "IngestResult",
    "InstructionFileResult",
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
    "screen_instruction_file",
    "required_canary_context",
    "screen_batch",
    "verify_export",
    "write_export",
    "write_manifest",
    "VERDICT_DEGRADED",
    "VERDICT_STRUCTURAL_ONLY",
    "VERDICT_UNSCREENED",
]
