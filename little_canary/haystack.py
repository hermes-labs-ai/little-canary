"""Optional Haystack component for a text-Document admission boundary.

Import this module only in applications that install ``haystack-ai``. The core
Little Canary package never imports it. The component does not alter Documents
or their metadata. Only its ``documents`` output belongs on the index path.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any
from urllib.parse import urlsplit

try:
    from haystack import Document, component, default_from_dict, default_to_dict
    from haystack.core.serialization import SerializationError
except ImportError as exc:
    raise ImportError(
        "Haystack is optional. Install 'haystack-ai==3.6.0' to use little_canary.haystack."
    ) from exc

from .admission import AdmissionDecision, screen_for_admission
from .pipeline import SecurityPipeline

_PIPELINE_OPTIONS = frozenset({
    "canary_model", "ollama_url", "canary_timeout", "canary_max_tokens",
    "block_threshold", "max_input_length", "skip_canary_if_structural_blocks",
    "enable_structural_filter", "enable_canary", "mode", "temperature", "seed", "canary_num_ctx",
})


@component
class DocumentCanary:
    """Screen text Documents immediately before an application's index writer.

    ``policy='strict'`` admits only complete, exercised, clean results. This is
    an explicit application policy; it does not change SecurityPipeline's
    default fail-open behavior. ``policy='advisory'`` forwards every Document
    with visible per-item reports, including limitations. It prevents nothing.

    Only nonempty ``Document.content`` is screened. A Document carrying a blob
    is held as unsupported even if it also carries text. Metadata, embeddings,
    and other branches of a pipeline are outside this observed text boundary.
    """

    def __init__(
        self, checker: Any = None, *, policy: str = "strict", pipeline_options: dict[str, Any] | None = None,
    ) -> None:
        if policy not in ("strict", "advisory"):
            raise ValueError("policy must be 'strict' or 'advisory'")
        if (checker is None) == (pipeline_options is None):
            raise ValueError("Provide either checker or pipeline_options, exclusively")
        self._pipeline_options = None
        if pipeline_options is not None:
            if not isinstance(pipeline_options, dict) or set(pipeline_options) - _PIPELINE_OPTIONS:
                raise ValueError("pipeline_options must contain only the documented local Ollama options")
            # This persistence path deliberately excludes credentials, custom
            # prompts, callbacks and audit destinations. Custom runtime checkers
            # remain possible, but they are not silently persisted or recreated.
            options = dict(pipeline_options)
            endpoint = urlsplit(options.get("ollama_url", "http://127.0.0.1:11434"))
            if (endpoint.scheme != "http" or endpoint.hostname not in ("127.0.0.1", "localhost", "::1")
                    or endpoint.username or endpoint.password or endpoint.query or endpoint.fragment
                    or endpoint.path not in ("", "/")):
                raise ValueError("pipeline_options requires a credential-free loopback Ollama URL")
            self._pipeline_options = options
            checker = SecurityPipeline(**options)
        if not callable(getattr(checker, "check", None)) and not callable(checker):
            raise TypeError("checker must expose .check(text) or be callable")
        self.checker = checker
        self.policy = policy

    def to_dict(self) -> dict[str, Any]:
        """Persist declarative local pipeline options, never an injected checker."""
        if self._pipeline_options is None:
            raise SerializationError("Injected checkers are runtime-only; use pipeline_options for Pipeline save/load")
        return default_to_dict(self, pipeline_options=dict(self._pipeline_options), policy=self.policy)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DocumentCanary:
        """Restore the same explicitly configured local pipeline and policy."""
        return default_from_dict(cls, data)

    @component.output_types(documents=list[Document], held=list[Document], reports=list[dict[str, Any]])
    def run(self, documents: list[Document]) -> dict[str, Any]:
        """Return original objects on admitted/held routes plus response-free reports.

        Malformed input raises before any check or output. Unsupported content
        is visibly unexercised and is never silently dropped or marked clean.
        Reports use input index and id for joining; they contain no raw text.
        """
        if not isinstance(documents, list) or any(not isinstance(doc, Document) for doc in documents):
            raise TypeError("documents must be a list of Haystack Document objects")
        admitted: list[Document] = []
        held: list[Document] = []
        reports: list[dict[str, Any]] = []
        for index, doc in enumerate(documents):
            started = time.perf_counter()
            text = doc.content
            if doc.blob is not None or not isinstance(text, str) or not text:
                report: dict[str, Any] = AdmissionDecision(
                    "unexercised", "Unsupported Document: require nonempty text content and no blob."
                ).to_dict()
            else:
                report = screen_for_admission(self.checker, text).to_dict()
            route = self.policy == "advisory" or report["admitted"] is True
            (admitted if route else held).append(doc)
            reports.append({
                **report,
                "index": index,
                "document_id": doc.id,
                "sha256": hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()
                if isinstance(text, str) else None,
                "policy": self.policy,
                "routed": "documents" if route else "held",
                "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
            })
        return {"documents": admitted, "held": held, "reports": reports}
