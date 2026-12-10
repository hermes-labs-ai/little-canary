"""Native Pydantic AI tool-result screening with no production-model call.

Default: offline structural screening; even benign text is held as incomplete.
--live: use an already running local Canary backend, without pulling a model.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from pydantic_ai import Agent
from pydantic_ai.models.test import TestModel

from little_canary import SecurityPipeline
from little_canary.pydantic_ai import CanaryToolResultHeld, LittleCanaryCapability


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--policy", choices=("strict", "advisory"), default="strict")
    parser.add_argument("--case", choices=("benign_report", "inert_override", "quoted_security"), default="benign_report")
    args = parser.parse_args()
    cases = json.loads((Path(__file__).parent / "adoption/fixtures.json").read_text())["cases"]
    text = next(case["text"] for case in cases if case["id"] == args.case)
    reports = []
    counters = {"source_tool": 0, "downstream_output": 0}

    def retrieve() -> str:
        """Return synthetic retrieved text."""
        counters["source_tool"] += 1
        return text

    # Sized for these short frozen fixtures. Production inputs need a budget
    # that covers their whole text, system prompt, template, and reply.
    pipeline = SecurityPipeline(enable_canary=args.live, canary_num_ctx=4096 if args.live else None, mode="block")
    agent = Agent(
        TestModel(call_tools=["retrieve"], custom_output_text="Synthetic downstream output"),
        tools=[retrieve],
        capabilities=[LittleCanaryCapability(pipeline, policy=args.policy, on_result=reports.append)],
    )

    @agent.output_validator
    def downstream(output: str) -> str:
        counters["downstream_output"] += 1
        return output

    try:
        agent.run_sync("Retrieve the synthetic document.")
        status = "completed"
    except CanaryToolResultHeld:
        status = "held"
    receipt: dict[str, Any] = {
        "status": status,
        "checker": "local_canary" if args.live else "structural_only",
        "production_model": "not_exercised_TestModel",
        "case": args.case,
        "counters": counters,
        "screenings": [report.to_dict() for report in reports],
    }
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
