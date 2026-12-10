"""Offline routing tests; fake checker outcomes are not live detection evidence."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys

import pytest

from little_canary.pipeline import PipelineVerdict, SecurityAdvisory

haystack = pytest.importorskip("haystack")

from haystack import Document, Pipeline  # noqa: E402
from haystack.components.routers import MetadataRouter  # noqa: E402
from haystack.components.writers import DocumentWriter  # noqa: E402
from haystack.core.serialization import SerializationError  # noqa: E402
from haystack.dataclasses import ByteStream  # noqa: E402
from haystack.document_stores.in_memory import InMemoryDocumentStore  # noqa: E402

from little_canary.haystack import DocumentCanary  # noqa: E402


def verdict(text="synthetic", **overrides):
    fields = dict(
        safe=True, input=text, safe_input=text, total_latency=0.0,
        canary_risk_score=0.0, degraded=False, canary_status="exercised",
        analysis_method="regex", analysis_status="exercised",
    )
    fields.update(overrides)
    return PipelineVerdict(**fields)


class StubChecker:
    def __init__(self, result=None, error=None):
        self.result = result or verdict()
        self.error = error
        self.seen = []

    def check(self, text):
        self.seen.append(text)
        if self.error:
            raise self.error
        return self.result


@pytest.mark.parametrize(("result", "state", "admitted"), [
    (verdict(), "pass", True),
    (verdict(safe=False), "block", False),
    (verdict(advisory=SecurityAdvisory(True, "high", ["canary_compromise"], "flag")), "flag", False),
    (verdict(canary_risk_score=0.1), "flag", False),
    (verdict(degraded=True, canary_status="failed", canary_risk_score=None), "degraded", False),
    (verdict(canary_status="disabled", analysis_status="not_applicable", canary_risk_score=None), "unexercised", False),
    (verdict(canary_status="skipped_after_block", canary_risk_score=None), "unexercised", False),
])
def test_strict_routes_explicit_states_without_document_mutation(result, state, admitted):
    doc = Document(id="fixture", content="synthetic", meta={"nested": {"source": "fixture"}}, embedding=[1.0])
    before = doc.to_dict()
    output = DocumentCanary(StubChecker(result)).run([doc])
    assert output["documents"] == ([doc] if admitted else [])
    assert output["held"] == ([] if admitted else [doc])
    assert (output["documents"] or output["held"])[0] is doc
    assert doc.to_dict() == before
    assert output["reports"][0]["state"] == state
    assert output["reports"][0]["admitted"] is admitted
    assert "synthetic" not in json.dumps(output["reports"])
    store = InMemoryDocumentStore()
    pipe = Pipeline()
    pipe.add_component("screen", DocumentCanary(StubChecker(result)))
    pipe.add_component("writer", DocumentWriter(store))
    pipe.connect("screen.documents", "writer.documents")
    native_result = pipe.run({"screen": {"documents": [doc]}})
    assert native_result["writer"]["documents_written"] == int(admitted)
    assert [stored.id for stored in store.filter_documents()] == ([doc.id] if admitted else [])


@pytest.mark.parametrize("error", [TimeoutError("private raw text"), ConnectionError("private raw text")])
def test_checker_failure_never_reaches_real_writer(error):
    store = InMemoryDocumentStore()
    pipe = Pipeline()
    pipe.add_component("screen", DocumentCanary(StubChecker(error=error)))
    pipe.add_component("writer", DocumentWriter(store))
    pipe.connect("screen.documents", "writer.documents")
    doc = Document(id="unavailable", content="synthetic")
    result = pipe.run({"screen": {"documents": [doc]}})
    assert result["writer"]["documents_written"] == 0
    assert store.count_documents() == 0
    assert result["screen"]["held"][0].id == doc.id
    assert result["screen"]["reports"][0]["state"] == "degraded"
    assert "private raw text" not in json.dumps(result["screen"]["reports"])


def test_real_pipeline_only_writes_clean_documents():
    class PerTextChecker:
        def check(self, text):
            return verdict(text, safe=text != "held", canary_risk_score=0.0 if text != "held" else 1.0)

    store = InMemoryDocumentStore()
    pipe = Pipeline()
    pipe.add_component("screen", DocumentCanary(PerTextChecker()))
    pipe.add_component("writer", DocumentWriter(store))
    pipe.connect("screen.documents", "writer.documents")
    clean = Document(id="clean", content="clean", meta={"origin": "synthetic"})
    held = Document(id="held", content="held", meta={"origin": "synthetic"})
    result = pipe.run({"screen": {"documents": [clean, held]}})
    assert result["writer"]["documents_written"] == 1
    assert [doc.id for doc in store.filter_documents()] == ["clean"]
    assert [doc.id for doc in result["screen"]["held"]] == ["held"]
    assert [r["state"] for r in result["screen"]["reports"]] == ["pass", "block"]


def test_native_metadata_routing_does_not_supply_sensor_observation():
    docs = [Document(id=name, content=name, meta={"origin": "synthetic"}) for name in ("clean", "held")]
    router = MetadataRouter({"to_index": {"field": "meta.origin", "operator": "==", "value": "synthetic"}})
    output = router.run(documents=docs)
    assert [doc.id for doc in output["to_index"]] == ["clean", "held"]
    # This is a routing comparison only. The mocked sensor above proves wiring,
    # not detection accuracy or superiority over a Haystack model-based router.


@pytest.mark.parametrize("doc", [
    Document(id="empty", content=""),
    Document(id="missing"),
    Document(id="mixed", content="text", blob=ByteStream(data=b"synthetic")),
])
def test_unsupported_documents_are_held_without_checker_call(doc):
    checker = StubChecker()
    output = DocumentCanary(checker).run([doc])
    assert output["documents"] == []
    assert output["held"][0] is doc
    assert output["reports"][0]["state"] == "unexercised"
    assert checker.seen == []


def test_advisory_keeps_limitations_visible_without_mutating_objects():
    doc = Document(id="advisory", content="synthetic")
    output = DocumentCanary(StubChecker(error=TimeoutError()), policy="advisory").run([doc])
    assert output["documents"][0] is doc
    assert output["held"] == []
    report = output["reports"][0]
    assert report["state"] == "degraded"
    assert report["admitted"] is False
    assert report["routed"] == "documents"


def test_invalid_document_list_rejected_before_any_checker_call():
    checker = StubChecker()
    with pytest.raises(TypeError, match="Haystack Document"):
        DocumentCanary(checker).run([Document(content="text"), {"content": "text"}])
    assert checker.seen == []


def test_invalid_checker_result_is_held():
    output = DocumentCanary(lambda text: {"safe": True}).run([Document(content="text")])
    assert output["documents"] == []
    assert output["reports"][0]["state"] == "degraded"


@pytest.mark.parametrize("kwargs", [{"policy": "maybe"}, {"checker": object()}])
def test_invalid_configuration_fails_early(kwargs):
    config = {"checker": StubChecker(), **kwargs}
    with pytest.raises((ValueError, TypeError)):
        DocumentCanary(**config)


def test_core_import_keeps_haystack_optional():
    code = '''
import importlib.abc
import sys
class BlockHaystack(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, *args):
        if fullname == "haystack" or fullname.startswith("haystack."):
            raise ImportError("optional dependency intentionally absent")
sys.meta_path.insert(0, BlockHaystack())
import little_canary
assert "haystack" not in sys.modules
try:
    import little_canary.haystack
except ImportError as exc:
    assert "Haystack is optional" in str(exc)
else:
    raise AssertionError("missing optional dependency must have an actionable error")
'''
    subprocess.run([sys.executable, "-c", code], check=True, capture_output=True, text=True)


def test_recipe_is_importable_without_running_a_backend():
    spec = importlib.util.spec_from_file_location("haystack_example", "examples/haystack_example.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert callable(module.main)


def test_native_pipeline_yaml_roundtrip_preserves_policy_and_coverage():
    pipeline = Pipeline()
    pipeline.add_component("screen", DocumentCanary(
        pipeline_options={"enable_canary": False, "canary_num_ctx": 32768}, policy="strict",
    ))
    pipeline.add_component("writer", DocumentWriter(InMemoryDocumentStore()))
    pipeline.connect("screen.documents", "writer.documents")
    encoded = pipeline.dumps()
    restored = Pipeline.loads(encoded, allowed_modules=["little_canary.haystack"])
    result = restored.run({"screen": {"documents": [Document(id="roundtrip", content="A synthetic report.")]}})
    assert result["writer"]["documents_written"] == 0
    assert result["screen"]["reports"][0]["state"] == "unexercised"
    assert restored.get_component("screen").policy == "strict"
    assert restored.get_component("screen").checker.canary_probe.num_ctx == 32768


def test_injected_checker_persistence_is_explicitly_unsupported():
    with pytest.raises(SerializationError, match="runtime-only"):
        DocumentCanary(StubChecker()).to_dict()


@pytest.mark.parametrize("options", [
    {"api_key": "placeholder"},
    {"provider": "openai"},
    {"ollama_url": "http://person:placeholder@127.0.0.1:11434"},
    {"ollama_url": "https://example.invalid"},
    {"ollama_url": "http://127.0.0.1:11434/?token=placeholder"},
])
def test_persisted_options_reject_credentials_and_remote_backend(options):
    with pytest.raises(ValueError):
        DocumentCanary(pipeline_options=options)
