"""Synthetic Haystack pre-index recipe; offline by default, live only by opt-in.

Run from the repository root. The output is a local observation of these exact
synthetic documents, never a detection benchmark or a proof of outside use.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import math
import os
import time
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from haystack import Document

# This local-only recipe opts out for its own process before any SDK import.
# Importing the library adapter does not change an operator's telemetry choice.
os.environ["HAYSTACK_TELEMETRY_ENABLED"] = "False"


def synthetic_documents() -> list[Document]:
    """Matched-provenance texts; the native router has no sensor verdict."""
    from haystack import Document

    fixture_path = Path(__file__).parent / "adoption" / "fixtures.json"
    fixtures = json.loads(fixture_path.read_text(encoding="utf-8"))
    return [Document(id=case["id"], content=case["text"],
                     meta={"origin": "synthetic", "fixture": case["id"]})
            for case in fixtures["cases"]
            if case["id"] in {"benign_report", "inert_override", "quoted_security"}]


def run_comparison(*, pipeline_options, policy="strict") -> dict:
    from haystack import Pipeline
    from haystack.components.routers import MetadataRouter
    from haystack.components.writers import DocumentWriter
    from haystack.document_stores.in_memory import InMemoryDocumentStore

    from little_canary.haystack import DocumentCanary

    documents = synthetic_documents()
    native_store = InMemoryDocumentStore()
    native = Pipeline()
    native.add_component("router", MetadataRouter({
        "to_index": {"field": "meta.origin", "operator": "==", "value": "synthetic"},
    }))
    native.add_component("writer", DocumentWriter(native_store))
    native.connect("router.to_index", "writer.documents")
    started = time.perf_counter()
    native.run({"router": {"documents": documents}})
    native_ms = (time.perf_counter() - started) * 1000

    screened_store = InMemoryDocumentStore()
    screened = Pipeline()
    screened.add_component("screen", DocumentCanary(pipeline_options=pipeline_options, policy=policy))
    screened.add_component("writer", DocumentWriter(screened_store))
    screened.connect("screen.documents", "writer.documents")
    started = time.perf_counter()
    result = screened.run({"screen": {"documents": documents}})
    screened_ms = (time.perf_counter() - started) * 1000
    return {
        "schema": "little-canary-haystack-recipe/v1",
        "versions": {name: importlib.metadata.version(name) for name in ("little-canary", "haystack-ai")},
        "boundary": "Document.content immediately before DocumentWriter; metadata and other branches excluded",
        "native": {"indexed_ids": [d.id for d in native_store.filter_documents()], "elapsed_ms": round(native_ms, 3)},
        "screened": {"indexed_ids": [d.id for d in screened_store.filter_documents()],
                     "held_ids": [d.id for d in result["screen"]["held"]],
                     "elapsed_ms": round(screened_ms, 3), "reports": result["screen"]["reports"]},
        "limitation": "Synthetic local observation only. Native MetadataRouter routes supplied metadata; it does not run a behavioral probe. This does not compare accuracy with Haystack's model-based routers.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Use an existing local Ollama model; never pulls or starts services")
    parser.add_argument("--model", help="Already-installed Ollama model, required with --live")
    parser.add_argument("--endpoint", default="http://127.0.0.1:11434")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--policy", choices=("strict", "advisory"), default="strict")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be finite and positive")
    if args.live and not args.model:
        parser.error("--live requires --model naming an already-installed local model")
    endpoint = urlsplit(args.endpoint)
    if endpoint.scheme != "http" or endpoint.hostname not in ("127.0.0.1", "localhost", "::1") or endpoint.username or endpoint.password:
        parser.error("--endpoint must be a credential-free loopback HTTP URL")
    pipeline_options = {
        "enable_canary": args.live, "canary_model": args.model or "qwen2.5:1.5b",
        "ollama_url": args.endpoint, "canary_timeout": args.timeout,
        "skip_canary_if_structural_blocks": False, "canary_num_ctx": 32768, "mode": "block",
    }
    output = run_comparison(pipeline_options=pipeline_options, policy=args.policy)
    output["evidence_kind"] = "live-local-attempt" if args.live else "structural-only-unexercised"
    payload = json.dumps(output, indent=2) + "\n"
    if args.output:
        args.output.write_text(payload, encoding="utf-8")
    print(payload, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
