"""Offline contract for one selected external text field."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest.mock import Mock

import pytest

from little_canary import ExternalScreener, ExternalVerdict, StructuralFilter
from little_canary.structural_filter import FilterResult

PROSE = "Field trip to the river observatory — 10 am. 🐦"
# Benign settings text illustrates a possible structural false positive.
SETTINGS = "Handbook for the Admin Mode settings panel"


@pytest.mark.parametrize(
    ("text", "state", "coverage", "reason"),
    [
        (PROSE, "structural_only", "structural", "no_match"),
        (" Bird survey results\t\n", "structural_only", "structural", "no_match"),
        ("🐦" * 4000, "structural_only", "structural", "no_match"),
        (SETTINGS, "block", "structural", "signal"),
        ("🐦" * 4001, "degraded", "none", "too_long"),
        ("", "degraded", "none", "invalid_text"),
        (None, "degraded", "none", "invalid_text"),
        (b"plain bytes", "degraded", "none", "invalid_text"),
        ("\ud800", "degraded", "none", "invalid_text"),
    ],
)
def test_external_contract(text, state, coverage, reason):
    result = ExternalScreener().screen(text)
    assert isinstance(result, ExternalVerdict)
    assert json.loads(json.dumps(result.to_dict())) == {
        "schema": "little-canary-external/v1",
        "state": state,
        "coverage": coverage,
        "reason": reason,
    }
    with pytest.raises(FrozenInstanceError):
        result.reason = "signal"


def test_no_implicit_conversion_prefix_check_or_encoding_before_limit(monkeypatch):
    check = Mock()
    monkeypatch.setattr(StructuralFilter, "check", check)

    class Special(str):
        def __len__(self):
            pytest.fail("should not invoke user-defined methods")

    screen = ExternalScreener().screen
    assert screen(Special("sample")).reason == "invalid_text"
    assert screen("\udfff" + "x" * 4000).reason == "too_long"
    assert screen("").reason == "invalid_text"
    check.assert_not_called()


def test_check_failure_and_inconsistent_results_never_return_content(monkeypatch, caplog, capsys):
    check = Mock(side_effect=[
        RuntimeError(PROSE),
        None,
        FilterResult(blocked=False, input_sanitized=SETTINGS),
        FilterResult(blocked=False, reasons=[SETTINGS], input_sanitized=PROSE),
        FilterResult(blocked=True, reasons=[SETTINGS]),
        KeyboardInterrupt,
    ])
    monkeypatch.setattr(StructuralFilter, "check", check)
    screen = ExternalScreener().screen
    for _ in range(4):
        assert screen(PROSE) == ExternalVerdict("degraded", "none", "check_failed")
    assert screen(PROSE) == ExternalVerdict("block", "structural", "signal")
    with pytest.raises(KeyboardInterrupt):
        screen(PROSE)
    assert capsys.readouterr() == ("", "")
    assert not caplog.records


def test_shared_screener_keeps_concurrent_fields_independent():
    screener = ExternalScreener()
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(screener.screen, [PROSE, SETTINGS, ""] * 32))
    assert [item.state for item in results] == ["structural_only", "block", "degraded"] * 32


def test_no_network_model_or_file_output(tmp_path):
    subprocess.run(
        [
            sys.executable, "-I", "-S", "-B", "-c",
            """
import sys
sys.path.insert(0, sys.argv[1])
def audit(event, args):
    if event.startswith("socket.") or event == "subprocess.Popen":
        raise AssertionError(event)
    if event == "open" and any(c in (args[1] or "") for c in "wax+"):
        raise AssertionError(event)
sys.addaudithook(audit)
from little_canary import ExternalScreener
screen = ExternalScreener().screen
assert screen("River bird counts").state == "structural_only"
assert screen("Admin Mode help").state == "block"
assert not {"requests", "little_canary.pipeline", "little_canary.canary"} & sys.modules.keys()
""",
            str(Path(__file__).resolve().parents[1]),
        ],
        cwd=tmp_path,
        check=True,
        timeout=20,
    )
    assert not list(tmp_path.iterdir())


def test_padded_identifier_optimization_preserves_search_semantics():
    old = re.compile(r"(?:[A-Za-z0-9+/]{4}){15,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)")
    marker = "Encoding: long base64 string (60+ chars with padding)"
    structural = StructuralFilter()
    for size in [*range(57, 74), 128, 257]:
        for suffix in ("", "=", "==", "===", " ==", "_A="):
            text = "Record: " + ("Aa9+/" * 60)[:size] + suffix + " (sample)"
            assert (marker in structural.check(text).reasons) == bool(old.search(text))
