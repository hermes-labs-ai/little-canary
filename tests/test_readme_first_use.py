"""Exercise the public examples and compare the full preview transcript offline."""

import json
import re
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from little_canary import CanaryResult, SecurityAdvisory, SecurityPipeline, StructuralFilter, __version__
from little_canary.cli import main
from little_canary.demo import ATTACK_INPUT, DEMO_CASES, load_replay_fixture, replay_payload_sha256

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("first-use example attempted network access")

    monkeypatch.setattr("requests.sessions.Session.request", forbidden)


def test_readme_quotes_the_actual_structural_miss():
    assert f"> {ATTACK_INPUT}" in README
    assert not StructuralFilter().check(ATTACK_INPUT).blocked


def test_installs_and_links():
    for path in ("README.md", "docs/guide.md"):
        text = (ROOT / path).read_text(encoding="utf-8")
        assert set(re.findall(r"little-canary==([\d.]+)", text)) == {__version__}
    # A relative README link resolves on PyPI under the project page.
    for target in re.findall(r"\]\(([^)]+)\)", README):
        assert target.startswith(("https://", "#")), target


def test_readme_route_handles_partial_coverage_and_findings(capsys):
    snippet = README.split("```python\n", 1)[1].split("```", 1)[0]
    namespace = {}
    exec(compile(snippet, "README.md", "exec"), namespace)
    assert capsys.readouterr().out.splitlines() == ["hold", "block"]
    route = namespace["route"]
    pipeline = SecurityPipeline(mode="block")
    reply = CanaryResult("Paris.", 0.0, "stub", "", "What is the capital of France?", True)
    pipeline.canary_probe.test = Mock(return_value=reply)
    assert route(pipeline.check, reply.user_input) == "forward"
    ok = pipeline.check(reply.user_input)
    assert route(Mock(side_effect=TimeoutError), "text") == "hold"
    for change in (
        {"degraded": True},
        {"canary_status": "failed"},
        {"analysis_status": "failed"},
        {"advisory": SecurityAdvisory(True, "low", [], "Review")},
    ):
        assert route(Mock(return_value=replace(ok, **change)), reply.user_input) == "hold"


def test_preview_and_new_input_rows_match_the_demo(capsys):
    main(["demo"])
    actual = capsys.readouterr().out.splitlines()
    source = (ROOT / "assets/preview-source.txt").read_text(encoding="utf-8")
    assert source.startswith("$ little-canary demo\n\n")
    expected = source.splitlines()[2:]
    # 0.5.2 printed every line except the new input rows. Check provenance,
    # coverage and the final scope as well as the verdicts.
    for case_id, prompt in DEMO_CASES:
        index = expected.index(f"CASE       {case_id}")
        expected.insert(index + 1, f"INPUT      {json.dumps(prompt)}")
    assert actual == expected


def _guide_comparison():
    guide = (ROOT / "docs/guide.md").read_text(encoding="utf-8")
    comparison = guide.split("### Check the same inputs yourself", 1)[1]
    snippet = comparison.split("```python\n", 1)[1].split("```", 1)[0]
    expected = comparison.split("```text\n", 1)[1].split("```", 1)[0]
    return compile(snippet, "docs/guide.md", "exec"), expected


def test_guide_structural_contrast_uses_real_demo_json(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["demo", "--json"]) == 0
    (tmp_path / "replay.json").write_text(capsys.readouterr().out, encoding="utf-8")
    snippet, expected = _guide_comparison()
    exec(snippet, {})
    assert capsys.readouterr().out == expected


@pytest.mark.parametrize("failure,exit_code,case_count", [("missing", 2, 0), ("second_case", 1, 1)])
def test_guide_never_prints_partial_replay_results(failure, exit_code, case_count, tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "fixture.json"
    if failure == "second_case":
        fixture = load_replay_fixture()
        fixture["cases"][1]["expected"]["block"] = False
        fixture["payload_sha256"] = replay_payload_sha256(fixture)
        source.write_text(json.dumps(fixture), encoding="utf-8")
    monkeypatch.setattr("little_canary.demo.DEFAULT_REPLAY_FIXTURE", source)
    assert main(["demo", "--json"]) == exit_code
    output = capsys.readouterr().out
    assert len(json.loads(output)["cases"]) == case_count
    (tmp_path / "replay.json").write_text(output, encoding="utf-8")
    snippet, _ = _guide_comparison()
    with pytest.raises(SystemExit, match="Replay not verified"):
        exec(snippet, {})
    assert capsys.readouterr().out == ""
