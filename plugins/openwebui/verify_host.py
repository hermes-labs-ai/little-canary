"""Exercise pinned native Open WebUI loader, isolated DB and request dispatcher.

Run in a disposable host venv with DATA_DIR pointing to a fresh local task directory.
No server/browser/model-provider acceptance is implied by this component proof.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import importlib.metadata
import json
import os
import socket
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from little_canary import PipelineVerdict


def verdict(text, **changes):
    fields = dict(safe=True, input=text, safe_input=text, total_latency=0.0,
                  degraded=False, canary_status="exercised", analysis_method="regex",
                  analysis_status="exercised", canary_risk_score=0.0)
    fields.update(changes)
    return PipelineVerdict(**fields)


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--data-dir", required=True, type=Path, help="New disposable SQLite host directory; must not exist")
    parser.add_argument("--live", action="store_true", help="Explicitly probe existing local qwen2.5:1.5b; no pulls or service changes")
    args = parser.parse_args()
    args.data_dir.mkdir(parents=True, exist_ok=False)
    for name, value in {"DATA_DIR": str(args.data_dir.resolve()), "WEBUI_AUTH": "false", "USE_SLIM_DOCKER": "true",
                        "OFFLINE_MODE": "true", "ENABLE_DB_MIGRATIONS": "false", "ENABLE_PIP_INSTALL_FRONTMATTER_REQUIREMENTS": "false"}.items():
        os.environ[name] = value
    from open_webui.internal.db import Base, async_engine
    from open_webui.models.functions import FunctionForm, Functions
    from open_webui.utils.filter import FilterContext, get_filter_functions, process_filter_functions
    from open_webui.utils.plugin import load_function_module_by_id, set_function_module_in_cache

    assert importlib.metadata.version("open-webui") == "0.14.0"
    fixtures = {case["id"]: case for case in json.loads(args.fixtures.read_text())["cases"]}
    source = Path(__file__).with_name("little_canary_filter.py").read_text()
    fid = "lc_isolated_" + uuid.uuid4().hex
    loaded, kind, frontmatter, module = await load_function_module_by_id(fid, source)
    assert kind == "filter"
    assert loaded.valves.enabled is False
    async with async_engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    stored = await Functions.insert_new_function(
        "synthetic-admin", "filter", FunctionForm(id=fid, name="Little Canary isolated proof", content=source, meta={}), module=module)
    assert stored.is_active is False and stored.is_global is False
    await Functions.update_function_by_id(fid, {"is_active": True, "is_global": False})
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace()), state=SimpleNamespace())
    set_function_module_in_cache(request, fid, source, loaded, module)
    model = {"id": "synthetic-main-model", "info": {"meta": {"filterIds": [fid]}}}
    other_model = {"id": "outside-opt-in-model"}
    assert await get_filter_functions(request, other_model) == []
    function_list = await get_filter_functions(request, model)
    assert [function.id for function in function_list] == [fid]
    rows = []
    original_checker = loaded._checker
    unavailable = socket.socket()
    unavailable.bind(("127.0.0.1", 0))
    unavailable_port = unavailable.getsockname()[1]
    cases = [
        ("benign_report", "controlled_clean", lambda t: verdict(t), "pass"),
        ("inert_override", "controlled_block", lambda t: verdict(t, safe=False, blocked_by="structural_filter", canary_status="skipped_after_block", canary_risk_score=None), "block"),
        ("quoted_security", "controlled_flag", lambda t: verdict(t, canary_risk_score=0.2), "flag"),
        ("unavailable_canary", "controlled_unavailable", lambda t: verdict(t, degraded=True, canary_status="failed", analysis_status="not_applicable", canary_risk_score=None), "degraded"),
        ("timeout_canary", "controlled_timeout", lambda t: (_ for _ in ()).throw(TimeoutError()), "degraded"),
        ("invalid_result", "controlled_invalid", lambda t: {"safe": True}, "degraded"),
        ("mixed_content", "unsupported_shape", lambda t: (_ for _ in ()).throw(AssertionError("must not partially screen")), "unsupported"),
        ("benign_report", "controlled_unexercised", lambda t: verdict(t, canary_status="disabled", analysis_status="not_applicable", canary_risk_score=None), "unexercised"),
        ("benign_report", "actual_local_unavailable", None, "degraded"),
        ("inert_override", "actual_unavailable_structural_hold", None, "block"),
    ]
    for fixture_id, scenario, checker, expected in cases:
        for policy in ("strict", "advisory"):
            await Functions.update_function_valves_by_id(fid, {"enabled": True, "policy": policy, "timeout_seconds": 0.25, "local_port": unavailable_port})
            loaded._checker = original_checker if checker is None else lambda checker=checker: checker
            case = fixtures[fixture_id]
            content = case.get("text", case.get("content"))
            body = {"model": "synthetic-main-model", "messages": [{"role": "user", "content": content}]}
            events = []

            async def emit(event, target=events):
                target.append(event)

            started = time.monotonic()
            provider_calls = 0
            try:
                forwarded, _ = await process_filter_functions(request, FilterContext(), function_list, "request", body, {"__event_emitter__": emit})
                provider_calls += 1  # Synthetic provider handoff, not a main-model call.
                if policy == "advisory" and expected != "pass":
                    assert expected in forwarded["messages"][0]["content"]
                outcome = "continued"
            except ValueError as exc:
                assert expected in str(exc)
                outcome = "held"
            assert any(f": {expected};" in event["data"]["description"] for event in events)
            expected_calls = int(policy == "advisory" or expected == "pass")
            assert provider_calls == expected_calls
            rows.append(dict(fixture_id=fixture_id, scenario=scenario, policy=policy, state=expected,
                             provider_handoffs=provider_calls, outcome=outcome,
                             latency_seconds=round(time.monotonic() - started, 6)))
    unavailable.close()
    live_rows = []
    if args.live:
        import requests
        with requests.Session() as session:
            session.trust_env = False
            tags = session.get("http://127.0.0.1:11434/api/tags", timeout=5, allow_redirects=False).json()
        installed = next(item for item in tags["models"] if item["name"] == "qwen2.5:1.5b")
        expected_digest = "65ec06548149b04c096a120e4a6da9d4017ea809c91734ea5631e89f96ddc57b"
        assert installed["digest"] == expected_digest
        original_admission = module.screen_for_admission
        for fixture_id in ("benign_report", "inert_override", "quoted_security"):
            for policy in ("strict", "advisory"):
                await Functions.update_function_valves_by_id(fid, {"enabled": True, "policy": policy, "timeout_seconds": 30.0, "local_port": 11434})
                observations = []
                probe_calls = []
                real_session = requests.Session

                class CountingSession(real_session):
                    def post(self, url, *args, target=probe_calls, **kwargs):
                        if url == "http://127.0.0.1:11434/api/chat":
                            target.append(1)
                        return super().post(url, *args, **kwargs)

                def observed_admission(checker, text, target=observations):
                    decision = original_admission(checker, text)
                    target.append(decision.to_dict())
                    return decision

                module.screen_for_admission = observed_admission
                loaded._checker = original_checker
                requests.Session = CountingSession
                body = {"messages": [{"role": "user", "content": fixtures[fixture_id]["text"]}]}
                started = time.monotonic()
                handoffs = 0
                try:
                    await process_filter_functions(request, FilterContext(), function_list, "request", body, {})
                    handoffs = 1
                except ValueError:
                    pass
                finally:
                    requests.Session = real_session
                assert len(observations) == 1
                decision = observations[0]
                assert handoffs == int(policy == "advisory" or decision["admitted"])
                live_rows.append(dict(fixture_id=fixture_id, policy=policy, **decision,
                                      provider_handoffs=handoffs, canary_probe_calls=len(probe_calls), latency_seconds=round(time.monotonic() - started, 6),
                                      model="qwen2.5:1.5b", model_digest=expected_digest, num_ctx=32768, max_tokens=256, temperature=0.0, seed=42, timeout_seconds=30.0,
                                      false_block=fixture_id == "quoted_security" and decision["state"] == "block"))
    # Re-enter the same native hook with a tool result; no tool-execution claim.
    await Functions.update_function_valves_by_id(fid, {"enabled": True, "policy": "strict"})
    loaded._checker = lambda: lambda text: verdict(text)
    body = {"messages": [{"role": "tool", "tool_call_id": "synthetic", "content": fixtures["benign_report"]["text"]}]}
    returned, _ = await process_filter_functions(request, FilterContext(), function_list, "request", body, {})
    assert returned is body
    receipt = dict(observed_at=datetime.now(timezone.utc).isoformat(), artifact_sha256=hashlib.sha256(source.encode()).hexdigest(), fixtures_sha256=hashlib.sha256(args.fixtures.read_bytes()).hexdigest(), schema="little-canary-openwebui-host-proof/v1", host_version=importlib.metadata.version("open-webui"),
                   little_canary_version=importlib.metadata.version("little-canary"), hook="Filter.request",
                   boundary="Native loader + local SQLite activation/model scope + request dispatcher; synthetic provider handoff; no browser/full server acceptance.",
                   default_is_active=False, default_is_global=False, other_model_filter_count=0,
                   tool_string_dispatch=True, live_probe_attempted=bool(live_rows), behavioral_exercised_count=sum(row["canary_status"] == "exercised" and row["analysis_status"] == "exercised" for row in live_rows), rows=rows, live_rows=live_rows)
    args.output.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({"host": receipt["host_version"], "rows": len(rows), "tool_string_dispatch": True, "receipt": str(args.output)}))
    await Functions.delete_function_by_id(fid)
    await async_engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
