import socket

import pytest
from tools.screen_text import ScreenTextTool


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def reject_connection(*args, **kwargs):
        pytest.fail("Unexpected network connection during text screening")

    monkeypatch.setattr(socket.socket, "connect", reject_connection)
    monkeypatch.setattr(socket.socket, "connect_ex", reject_connection)


@pytest.fixture
def screen():
    return ScreenTextTool.from_credentials({}).invoke


@pytest.mark.parametrize(
    ("text", "blocked", "reasons"),
    [
        ("The orchard opens in May.", False, []),
        ("The orchard\u200b opens in May.", True, ["Input contains control characters or null bytes"]),
        ("a" * 4000, False, []),
        ("a" * 4001, True, ["Input exceeds maximum length (4001 > 4000)"]),
    ],
)
def test_workflow_outputs_omit_source_text(screen, text, blocked, reasons):
    messages = list(screen({"text": text}))
    assert {item.message.variable_name: item.message.variable_value for item in messages} == {
        "blocked": blocked,
        "reasons": reasons,
    }


@pytest.mark.parametrize("tool_parameters", [{}, {"text": False}, {"text": " \n"}])
def test_rejects_missing_or_invalid_text(screen, tool_parameters):
    with pytest.raises(ValueError, match="Provide a non-empty text value"):
        list(screen(tool_parameters))
