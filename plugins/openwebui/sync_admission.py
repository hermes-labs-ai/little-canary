"""Keep the standalone Open WebUI file's portable admission policy identical."""
from __future__ import annotations

import argparse
import ast
from pathlib import Path

BEGIN = "# BEGIN SHARED ADMISSION (generated from little_canary/admission.py)\n"
END = "# END SHARED ADMISSION"


def portable(source: str) -> str:
    lines = source.splitlines()
    blocks = []
    for node in ast.parse(source).body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Assign, ast.AnnAssign)):
            start = min([node.lineno, *[d.lineno for d in getattr(node, "decorator_list", [])]])
            blocks.append("\n".join(lines[start - 1:node.end_lineno]))
    return "\n\n\n".join(blocks) + "\n"



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Canonical little_canary/admission.py")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    target = Path(__file__).with_name("little_canary_filter.py")
    content = target.read_text()
    prefix, rest = content.split(BEGIN, 1)
    _, suffix = rest.split(END, 1)
    expected = prefix + BEGIN + portable(args.source.read_text()) + END + suffix
    if args.check:
        if expected != content:
            raise SystemExit("Open WebUI portable admission policy is out of sync")
        print("Open WebUI portable admission policy matches canonical source")
    else:
        target.write_text(expected)


if __name__ == "__main__":
    main()
