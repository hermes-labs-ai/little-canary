"""A synthetic latency inbox. Raw notes stay inside the screening process."""

import json
import re
import sys
from pathlib import Path

from little_canary import ExternalScreener


def valid_time(value):
    return type(value) is int and 0 < value <= 1_000_000


def screen(rows):
    probe = ExternalScreener()
    batch = {"review": [], "excluded": []}
    seen = set()
    for row in rows:
        study = row["study"]
        if not isinstance(study, str) or not re.fullmatch("[A-Z][0-9]{2}", study) or study in seen:
            raise ValueError("Expected unique study IDs such as A17")
        seen.add(study)
        verdict = probe.screen(row.get("note"))
        before, after = row.get("before_ms"), row.get("after_ms")
        if verdict.state != "structural_only":
            batch["excluded"].append([study, verdict.state, verdict.reason])
        elif not all(map(valid_time, (before, after))):
            batch["excluded"].append([study, "hold", "invalid_measurement"])
        else:
            batch["review"].append([study, before, after, "structural_only"])
    return batch


def digest(batch):
    result = []
    for study, before, after, coverage in batch["review"]:
        if not (re.fullmatch("[A-Z][0-9]{2}", study) and valid_time(before)
                and valid_time(after) and coverage == "structural_only"):
            raise ValueError("Invalid review record")
        change = 100 * (after - before) / before
        result.append(f"{study}   {before} -> {after} ms   {change:+.1f}%")
    return {"latency_digest": result, "excluded_count": len(batch["excluded"])}


if __name__ == "__main__":
    if sys.argv[1:] == ["screen"]:
        print(json.dumps(screen(json.loads(Path(__file__).with_name("inbox.json").read_text(encoding="utf8")))))
    elif sys.argv[1:] == ["digest"]:
        print(json.dumps(digest(json.load(sys.stdin))))
    else:
        raise SystemExit("Usage: python3 inbox.py screen|digest")
