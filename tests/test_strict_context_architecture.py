"""Strict architecture capacity selection through real Requests dispatch, offline."""
import json

import pytest
import requests

from little_canary._local_transport import StrictLocalProbe
from little_canary.admission import screen_for_admission

from .test_admission_owned import http as http
from .test_admission_owned import native

CASES = [
    ({"general.architecture": "qwen2", "qwen2.context_length": 32768, "other.context_length": 1}, 32768, True),
    ({"general.architecture": "qwen2", "qwen2.context_length": 8192, "other.context_length": 32768}, 8192, True),
    ({"general.architecture": "qwen2", "qwen2.context_length": 1, "other.context_length": 32768}, 1, False),
    ({"general.architecture": "qwen2", "other.context_length": 32768}, None, False),
    *[({"general.architecture": "qwen2", "qwen2.context_length": value, "other.context_length": 32768}, None, False)
      for value in (None, True, False, 32768.0, "32768", 0, -1)],
    *[({"general.architecture": architecture, "qwen2.context_length": 32768}, None, False)
      for architecture in (None, True, 12, [], {}, "", " ", "qwen2.bad", "qwén2")],
    ({"qwen2.context_length": 32768}, 32768, True),
    *[({"qwen2.context_length": value}, None, False) for value in (None, True, 32768.0, "32768", 0, -1)],
    ({"qwen2.context_length": 32768, "other.context_length": 32768}, None, False),
    ({"qwen2.context_length": 8192, "other.context_length": 32768}, None, False),
    ({"qwen2.context_length": None, "other.context_length": 32768}, None, False),
    ({".context_length": 32768}, None, False),
    ({}, None, False),
]


@pytest.mark.parametrize("model_info,expected_length,admitted", CASES)
def test_strict_context_methods_and_native_admission_use_only_valid_architecture(
    http, monkeypatch, model_info, expected_length, admitted,
):
    calls, _ = http
    original_send = requests.adapters.HTTPAdapter.send
    def send(adapter, request, **kwargs):
        response = original_send(adapter, request, **kwargs)
        if request.url.endswith("/api/show"):
            data = response.json()
            data["model_info"] = model_info
            response._content = json.dumps(data).encode()
        return response
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    pipeline = native()
    probe = StrictLocalProbe(pipeline.canary_probe, pipeline.canary_probe.ollama_url)
    assert probe.context_length() == expected_length
    metadata = probe.context_metadata()
    if expected_length is None:
        assert metadata is None
    else:
        assert metadata["context_length"] == expected_length
    calls.clear()
    decision = screen_for_admission(pipeline, "What is the capital of France? Keep this exact tail.")
    assert decision.admitted is admitted
    assert sum(request.url.endswith("/api/chat") for request, _ in calls) == int(admitted)
    if not admitted:
        assert not decision.complete and decision.risk_score is None
        assert decision.context_preflight_passed is False
        assert decision.canary_status == decision.analysis_status == "not_attempted"
