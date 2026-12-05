"""Offline controls using the released Agent Framework and Little Canary APIs."""

import asyncio
import socket
import sys

import pytest
from agent_framework import (
    Agent,
    BaseChatClient,
    ChatMiddlewareLayer,
    ChatResponse,
    ChatResponseUpdate,
    Content,
    Message,
    MiddlewareFailure,
    ResponseStream,
)
from middleware import make_screening_middleware

from little_canary import PipelineVerdict, SecurityPipeline

USER_TEXT = "Synthetic request about tomorrow's weather."
MODEL_REPLY = "In-process model reply."


class RecordingModel(ChatMiddlewareLayer, BaseChatClient):
    """Intercept the final model call after the real framework's middleware."""

    def __init__(self):
        super().__init__()
        self.calls = []

    def _inner_get_response(self, *, messages, stream, options, **kwargs):
        self.calls.append([message.to_dict() for message in messages])
        if stream:
            async def updates():
                yield ChatResponseUpdate(
                    role="assistant", contents=[Content.from_text(MODEL_REPLY)], finish_reason="stop"
                )

            return ResponseStream(updates(), finalizer=ChatResponse.from_updates)

        async def response():
            return ChatResponse(messages=[Message("assistant", [MODEL_REPLY])], finish_reason="stop")

        return response()


@pytest.fixture(autouse=True)
def deny_network(monkeypatch):
    def reject(*args, **kwargs):
        pytest.fail("the offline example attempted network access")

    monkeypatch.setattr(socket.socket, "connect", reject)
    monkeypatch.setattr(socket.socket, "connect_ex", reject)
    monkeypatch.setattr(socket, "getaddrinfo", reject)


def run(model, middleware, messages, *, stream=False):
    async def invoke():
        agent = Agent(client=model, middleware=[middleware])
        if stream:
            return await agent.run(messages, stream=True).get_final_response()
        return await agent.run(messages)

    return asyncio.run(invoke())


def fixture_verdict(text, *, safe=True, degraded=False):
    return PipelineVerdict(
        safe=safe,
        input=text,
        safe_input="Private rewritten fixture." if safe else "",
        total_latency=0,
        summary="Private checker summary.",
        degraded=degraded,
        canary_status="failed" if degraded else "exercised",
        analysis_method="none" if degraded else "regex",
        analysis_status="not_applicable" if degraded else "exercised",
    )


@pytest.mark.parametrize("stream", [False, True])
def test_allows_each_user_message_once_and_preserves_payload(stream):
    inputs = []
    observations = []
    model = RecordingModel()
    messages = [
        Message("system", ["Synthetic house style."]),
        Message("user", ["How warm", "is it today?"]),
        Message("assistant", ["Prior synthetic reply."]),
        Message("user", [USER_TEXT]),
    ]

    def check(text):
        inputs.append(text)
        return fixture_verdict(text)

    middleware = make_screening_middleware(check, observations.append)
    assert run(model, middleware, messages, stream=stream).text == MODEL_REPLY
    assert inputs == ["How warm is it today?", USER_TEXT]
    assert model.calls == [[message.to_dict() for message in messages]]
    assert observations == [
        {
            "status": "checked",
            "safe": True,
            "degraded": False,
            "canary_status": "exercised",
            "analysis_method": "regex",
            "analysis_status": "exercised",
        }
    ] * 2


@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize("degraded", [False, True])
def test_unsafe_verdict_stops_before_model_even_when_degraded(stream, degraded):
    model = RecordingModel()
    observations = []

    def check(text):
        return fixture_verdict(text, safe=False, degraded=degraded)

    middleware = make_screening_middleware(check, observations.append)
    with pytest.raises(MiddlewareFailure):
        run(model, middleware, USER_TEXT, stream=stream)

    assert model.calls == []
    assert len(observations) == 1
    assert observations[0]["safe"] is False
    assert observations[0]["degraded"] is degraded


@pytest.mark.parametrize("block_on_degraded", [False, True])
def test_degraded_safe_verdict_keeps_coverage_and_routing_separate(block_on_degraded):
    model = RecordingModel()
    observations = []

    def check(text):
        return fixture_verdict(text, degraded=True)

    middleware = make_screening_middleware(check, observations.append, block_on_degraded=block_on_degraded)
    if block_on_degraded:
        with pytest.raises(MiddlewareFailure):
            run(model, middleware, USER_TEXT)
        assert model.calls == []
    else:
        assert run(model, middleware, USER_TEXT).text == MODEL_REPLY
        assert len(model.calls) == 1

    assert observations == [
        {
            "status": "checked",
            "safe": True,
            "degraded": True,
            "canary_status": "failed",
            "analysis_method": "none",
            "analysis_status": "not_applicable",
        }
    ]


@pytest.mark.parametrize("block_on_degraded", [False, True])
def test_checker_exception_records_unavailable_without_payload(block_on_degraded):
    model = RecordingModel()
    observations = []

    def check(text):
        raise ValueError(text)

    middleware = make_screening_middleware(check, observations.append, block_on_degraded=block_on_degraded)
    if block_on_degraded:
        with pytest.raises(MiddlewareFailure) as failure:
            run(model, middleware, USER_TEXT)
        assert USER_TEXT not in str(failure.value)
        assert model.calls == []
    else:
        assert run(model, middleware, USER_TEXT).text == MODEL_REPLY
        assert len(model.calls) == 1

    assert observations == [{"status": "unscreened", "reason": "checker_error"}]


@pytest.mark.parametrize(
    ("enabled", "message", "reason"),
    [
        (False, Message("user", [USER_TEXT]), "disabled"),
        (True, Message("user", [Content.from_data(b"fixture", media_type="image/png")]), "non_text_content"),
        (True, Message("user", [" "]), "empty_text"),
        (True, Message("assistant", [USER_TEXT]), "no_user_messages"),
    ],
)
def test_unscreened_requests_pass_through_with_an_explicit_reason(enabled, message, reason):
    model = RecordingModel()
    observations = []

    def check(text):
        pytest.fail("this request has no enabled user text to inspect")

    middleware = make_screening_middleware(check, observations.append, enabled=enabled, block_on_degraded=True)
    assert run(model, middleware, [message]).text == MODEL_REPLY
    assert model.calls == [[message.to_dict()]]
    assert observations == [{"status": "unscreened", "reason": reason}]


def test_mixed_user_content_preserves_non_text_without_claiming_to_check_it():
    model = RecordingModel()
    observations = []
    inputs = []
    message = Message("user", [USER_TEXT, Content.from_data(b"fixture", media_type="image/png")])

    def check(text):
        inputs.append(text)
        return fixture_verdict(text)

    middleware = make_screening_middleware(check, observations.append)
    assert run(model, middleware, [message]).text == MODEL_REPLY
    assert model.calls == [[message.to_dict()]]
    assert inputs == [USER_TEXT]
    assert len(observations) == 2
    assert {"status": "unscreened", "reason": "non_text_content"} in observations
    assert any(observation["status"] == "checked" for observation in observations)


def test_uses_the_released_structural_length_limit_without_claiming_canary_coverage():
    model = RecordingModel()
    observations = []
    checker = SecurityPipeline(enable_canary=False, max_input_length=12)
    middleware = make_screening_middleware(checker.check, observations.append)

    assert run(model, middleware, "a" * 12).text == MODEL_REPLY
    with pytest.raises(MiddlewareFailure):
        run(model, middleware, "a" * 13)

    assert len(model.calls) == 1
    assert [(item["safe"], item["canary_status"], item["analysis_status"]) for item in observations] == [
        (True, "disabled", "not_applicable"),
        (False, "disabled", "not_applicable"),
    ]


def test_missing_optional_host_has_install_guidance(monkeypatch):
    monkeypatch.setitem(sys.modules, "agent_framework", None)
    with pytest.raises((ImportError, RuntimeError), match="agent-framework-core"):
        make_screening_middleware(fixture_verdict, list().append)
