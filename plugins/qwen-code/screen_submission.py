"""Screen Qwen Code's submitted text projection via local Little Canary."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from tempfile import mkstemp

DEFAULT_PORT = 18421
REQUEST_TIMEOUT_SECONDS = 12
MAX_HOOK_BYTES = 1024 * 1024
MAX_CONFIG_BYTES = 4096
MAX_REQUEST_BYTES = 64 * 1024
# The server can echo accepted text using JSON ASCII escaping.
MAX_RESPONSE_BYTES = 4 * MAX_REQUEST_BYTES


@dataclass(frozen=True)
class ScreeningConfig:
    enabled: bool = False
    port: int = DEFAULT_PORT
    record_status: bool = False


@dataclass(frozen=True)
class ScreeningResult:
    inspection: str
    detail: str
    decision: str = "allow"

    def hook_output(self) -> dict[str, str]:
        message = (
            f"Little Canary submitted text: inspection={self.inspection}, route={self.decision} ({self.detail})."
        )
        field = "reason" if self.decision == "block" else "systemMessage"
        return {"decision": self.decision, field: message}


def read_config(path: Path) -> ScreeningConfig:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return ScreeningConfig()
    with os.fdopen(fd, "rb") as config:
        metadata = os.fstat(config.fileno())
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("expected a regular configuration file")
        if os.name == "posix" and (metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077):
            raise ValueError("expected a private configuration file")
        body = config.read(MAX_CONFIG_BYTES + 1)
    if len(body) > MAX_CONFIG_BYTES:
        raise ValueError("configuration too large")
    value = json.loads(body)
    if (
        not isinstance(value, dict)
        or value.keys() != {"enabled", "port", "record_status"}
        or type(value["enabled"]) is not bool
        or type(value["port"]) is not int
        or not 1 <= value["port"] <= 65535
        or type(value["record_status"]) is not bool
    ):
        raise ValueError("invalid screening configuration")
    return ScreeningConfig(**value)


def write_config(path: Path, config: ScreeningConfig) -> None:
    fd, temporary = mkstemp(dir=path.parent, prefix=".screening-config-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(asdict(config), stream)
            stream.write("\n")
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def configure(path: Path, argv: list[str]) -> None:
    parser = argparse.ArgumentParser(description="Configure this installed Little Canary extension.")
    commands = parser.add_subparsers(dest="command", required=True)
    enable = commands.add_parser("enable", help="enable screening for this installation")
    enable.add_argument("--port", type=int, default=DEFAULT_PORT, help="Little Canary loopback port")
    enable.add_argument("--record-status", action="store_true", help="record inspection and route metadata")
    commands.add_parser("disable", help="disable screening for this installation")
    args = parser.parse_args(argv)
    if args.command == "enable":
        if not 1 <= args.port <= 65535:
            enable.error("--port must be between 1 and 65535")
        config = ScreeningConfig(enabled=True, port=args.port, record_status=args.record_status)
    else:
        try:
            config = replace(read_config(path), enabled=False)
        except (OSError, ValueError, RecursionError):
            config = ScreeningConfig()
    try:
        write_config(path, config)
    except OSError:
        parser.error("could not write the installed extension configuration")
    print(f"Little Canary screening {'enabled' if config.enabled else 'disabled'}.")


def append_status(path: Path, result: ScreeningResult) -> None:
    record = {
        "time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "inspection": result.inspection,
        "route": result.decision,
        "detail": result.detail,
    }
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, (json.dumps(record) + "\n").encode())
    finally:
        os.close(fd)


def check_local(text: str, port: int) -> object:
    body = json.dumps({"text": text}, ensure_ascii=False).encode("utf-8")
    if len(body) > MAX_REQUEST_BYTES:
        raise ValueError("request too large")

    connection = HTTPConnection("127.0.0.1", port, timeout=REQUEST_TIMEOUT_SECONDS)
    try:
        headers = {"Content-Type": "application/json", "X-Little-Canary-Wait-Ms": str(REQUEST_TIMEOUT_SECONDS * 1000)}
        connection.request("POST", "/check", body=body, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("screening request failed")
        payload = response.read(MAX_RESPONSE_BYTES + 1)
        # A bounded HTTPResponse.read can stop before the declared length.
        remaining = getattr(response, "length", None)
        if isinstance(remaining, int) and remaining > 0:
            raise ValueError("incomplete screening response")
        if len(payload) > MAX_RESPONSE_BYTES:
            raise ValueError("verdict too large")
        return json.loads(payload)
    finally:
        connection.close()


def route_verdict(verdict: object) -> ScreeningResult:
    if (
        not isinstance(verdict, dict)
        or type(verdict.get("safe")) is not bool
        or type(verdict.get("degraded")) is not bool
        or not isinstance(verdict.get("canary_status"), str)
        or not isinstance(verdict.get("analysis_status"), str)
    ):
        decision = "block" if isinstance(verdict, dict) and verdict.get("safe") is False else "allow"
        return ScreeningResult("unavailable", "invalid verdict", decision)

    decision = "allow" if verdict["safe"] else "block"
    canary = verdict["canary_status"]
    analysis = verdict["analysis_status"]
    if decision == "block" and verdict.get("blocked_by") == "input_capacity":
        detail = (
            "the text is too long and its check did not start"
            if canary == "skipped_after_block"
            else "the check of this long text did not finish"
        )
        return ScreeningResult("unavailable", f"{detail}; not a finding", decision)
    if not verdict["degraded"] and canary == "exercised" and analysis == "exercised":
        advisory = verdict.get("advisory")
        detail = "advisory flag" if isinstance(advisory, dict) and advisory.get("flagged") is True else "verdict"
        return ScreeningResult("exercised", detail, decision)
    if decision == "block" and canary == "skipped_after_block" and not verdict["degraded"]:
        return ScreeningResult("structural-only", "behavioral check skipped", decision)
    return ScreeningResult("unavailable", "behavioral check incomplete", decision)


def evaluate(raw: bytes, config: ScreeningConfig) -> ScreeningResult:
    if not config.enabled:
        return ScreeningResult("uninspected", "disabled")
    try:
        if len(raw) > MAX_HOOK_BYTES:
            raise ValueError("input too large")
        event = json.loads(raw)
    except (ValueError, RecursionError):
        return ScreeningResult("uninspected", "invalid hook input")
    if not isinstance(event, dict) or event.get("hook_event_name") != "UserPromptSubmit":
        return ScreeningResult("uninspected", "unexpected hook event")
    submitted = event.get("submitted_prompt")
    if not isinstance(submitted, str) or not submitted.strip():
        return ScreeningResult("uninspected", "no submitted text")

    try:
        verdict = check_local(submitted, config.port)
    except (ValueError, OSError, HTTPException, RecursionError):
        return ScreeningResult("unavailable", "local check did not complete")
    return route_verdict(verdict)


def main() -> None:
    extension_dir = Path(__file__).resolve().parent
    config_path = extension_dir / "screening-config.json"
    if len(sys.argv) > 1:
        configure(config_path, sys.argv[1:])
        return

    raw = sys.stdin.buffer.read(MAX_HOOK_BYTES + 1)
    try:
        config = read_config(config_path)
    except (OSError, ValueError, RecursionError):
        result = ScreeningResult("uninspected", "invalid local configuration")
    else:
        result = evaluate(raw, config)
        if config.record_status:
            try:
                append_status(extension_dir / "screening-status.jsonl", result)
            except OSError:
                print("Little Canary could not write the local screening status.", file=sys.stderr)
    print(json.dumps(result.hook_output()))


if __name__ == "__main__":
    main()
