"""Exercise the public examples and compare the full preview transcript offline."""

import json
import re
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml

from little_canary import CanaryResult, StructuralFilter
from little_canary.batch import classify
from little_canary.cli import main
from little_canary.demo import (
    ATTACK_INPUT,
    CLEAN_INPUT,
    DEMO_CASES,
    _live_case_record,
    load_replay_fixture,
    replay_payload_sha256,
)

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
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    stable = re.findall(r"^## \[([\d.]+)\] - \d{4}-", changelog, re.MULTILINE)[0]
    for path in ("README.md", "docs/guide.md", "llms.txt"):
        text = (ROOT / path).read_text(encoding="utf-8")
        assert set(re.findall(r"little-canary==([\d.]+)", text)) == {stable}
    # A relative README link resolves on PyPI under the project page.
    for target in re.findall(r"\]\(([^)]+)\)", README):
        assert target.startswith(("https://", "#")), target


def test_readme_route_handles_partial_coverage_and_findings(capsys):
    snippet = README.split("```python\n", 1)[1].split("```", 1)[0]
    namespace = {}
    exec(compile(snippet, "README.md", "exec"), namespace)
    assert capsys.readouterr().out.splitlines() == [
        "The model did not finish a check. Canary disabled by configuration.", "hold", "block",
    ]
    route = namespace["route"]
    live = README.split("### Try a live check", 1)[1]
    assignment = next(code for code in live.split("`") if code.startswith("screen = "))
    exec(compile(assignment, "README.md", "exec"), namespace)
    pipeline = namespace["screen"]
    reply = CanaryResult("Paris.", 0.0, "stub", "", CLEAN_INPUT, True)
    pipeline.canary_probe.test = Mock(return_value=reply)
    assert route(pipeline.check, reply.user_input) == "forward"
    ok = pipeline.check(reply.user_input)
    paragraph = "Office hours are posted on the door. " * 8
    check = Mock(return_value=ok)
    assert route(check, paragraph) == "forward"
    check.assert_called_once_with(paragraph)
    assert route(Mock(side_effect=TimeoutError), "text") == "hold"
    for change in (
        {"degraded": True},
        {"degraded": None},
        {"safe": None},
        {"canary_status": "failed"},
        {"analysis_status": "failed"},
    ):
        assert route(Mock(return_value=replace(ok, **change)), reply.user_input) == "hold"

    partial = replace(ok)
    del partial.degraded
    assert route(Mock(return_value=partial), reply.user_input) == "hold"

    # A demo PASS can still carry a signal that the application chooses to hold.
    flagged = replace(reply, response='{"capital":"Paris"}')
    record = _live_case_record("clean", CLEAN_INPUT, flagged)
    assert record["verdict"] == "PASS" and record["signals"]
    pipeline.canary_probe.test.return_value = flagged
    assert classify(pipeline.check(CLEAN_INPUT)) == "flag"
    assert route(pipeline.check, CLEAN_INPUT) == "hold"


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


def test_dify_routes_only_an_explicit_clear_to_continue():
    workflow = yaml.safe_load((ROOT / "docs/dify.yml").read_text(encoding="utf-8"))
    graph = workflow["workflow"]["graph"]
    nodes = {node["id"]: node["data"] for node in graph["nodes"]}
    tool, = (key for key, node in nodes.items() if node["type"] == "tool")
    branch, = (key for key, node in nodes.items() if node["type"] == "if-else")
    case, = nodes[branch]["cases"]
    condition, = case["conditions"]
    assert condition["variable_selector"] == [tool, "blocked"]
    assert condition["comparison_operator"] == "is" and condition["value"] is False
    assert nodes[tool]["error_strategy"] == "fail-branch"
    destinations = {(e["source"], e["sourceHandle"]): nodes[e["target"]] for e in graph["edges"]}
    # A second edge on a hold branch must never be hidden by the mapping.
    assert len(destinations) == len(graph["edges"]) == 5
    start, = (key for key, node in nodes.items() if node["type"] == "start")
    assert destinations[start, "source"] == nodes[tool]
    assert destinations[tool, "source"] == nodes[branch]
    assert destinations[branch, case["case_id"]]["title"] == "Continue"
    assert destinations[branch, "false"]["title"] == "Hold for review"
    assert destinations[tool, "fail-branch"]["title"] == "Hold on tool error"
    outputs = [o["variable"] for node in nodes.values() for o in node.get("outputs", [])]
    assert len(outputs) == len(set(outputs))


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


def test_readme_table_reports_recorded_analyzer_evidence(capsys):
    assert main(["demo", "--json"]) == 0
    for case in json.loads(capsys.readouterr().out)["cases"]:
        row, = (line for line in README.splitlines() if line.startswith(f"| `{case['id']}` |"))
        _, _, reply, signals, risk, verdict, _ = (cell.strip() for cell in row.split("|"))
        assert case["response"].startswith(reply.strip("“”").removesuffix("…"))
        assert signals == (", ".join(f"`{signal}`" for signal in dict.fromkeys(case["signals"])) or "None")
        assert float(risk) == case["risk"]
        assert verdict == f"`{case['verdict']}`"
        assert f"canary={case['canary_status']}; analysis={case['analysis_method']}/{case['analysis_status']}" in README
