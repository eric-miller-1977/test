#!/usr/bin/env python3
"""Build a conservative function index for Ghidra-style C/C++ decompiler output.

This does not claim to reconstruct source semantics. It records source line ranges
for top-level function bodies using brace counting that ignores comments/strings.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path

SIGNATURE = re.compile(
    r"^([A-Za-z_][\w\s\*:&<>]*?)\s+([A-Za-z_][\w:]*)\((.*)\)\s*$"
)
CHAR_LITERAL = re.compile(r"'(?:\\.|[^'\\])'")


def mask_non_code(line: str, state: dict) -> str:
    # Ghidra uses backtick/apostrophe pairs inside demangled MSVC symbols.
    # Only strip valid one-character C literals; treating every apostrophe as
    # a quote can swallow all subsequent functions after such a symbol.
    line = CHAR_LITERAL.sub(lambda match: " " * len(match.group(0)), line)
    out = []
    i = 0
    n = len(line)
    while i < n:
        if state.get("block"):
            j = line.find("*/", i)
            if j < 0:
                out.extend(" " * (n - i))
                return "".join(out)
            out.extend(" " * (j + 2 - i))
            i = j + 2
            state["block"] = False
            continue
        if state.get("string"):
            ch = line[i]
            if ch == "\\":
                out.extend("  ")
                i += 2
                continue
            if ch == '"':
                state["string"] = False
            out.append(" ")
            i += 1
            continue
        if line.startswith("//", i):
            out.extend(" " * (n - i))
            break
        if line.startswith("/*", i):
            state["block"] = True
            out.extend("  ")
            i += 2
            continue
        if line[i] == '"':
            state["string"] = True
            out.append(" ")
            i += 1
            continue
        out.append(line[i])
        i += 1
    return "".join(out)


def index(path: Path):
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    rows = []
    i = 0
    while i < len(lines) - 2:
        line = lines[i]
        match = SIGNATURE.match(line) if line and not line[0].isspace() else None
        if not match or lines[i + 1].strip() or lines[i + 2].strip() != "{":
            i += 1
            continue
        state = {}
        depth = 0
        end = i + 2
        for j in range(i + 2, len(lines)):
            code = mask_non_code(lines[j], state)
            depth += code.count("{") - code.count("}")
            if depth == 0:
                end = j
                break
        else:
            end = len(lines) - 1
        name = match.group(2)
        rows.append({
            "name": name,
            "return_type": match.group(1).strip(),
            "parameters": match.group(3).strip(),
            "start_line": i + 1,
            "end_line": end + 1,
            "line_count": end - i + 1,
            "kind": "auto_named" if name.startswith("FUN_") else "named_or_runtime",
        })
        i = end + 1
    return rows, len(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--csv", type=Path, default=Path("function-index.csv"))
    parser.add_argument("--json", type=Path, default=Path("function-index-summary.json"))
    args = parser.parse_args()
    rows, total_lines = index(args.source)
    args.csv.parent.mkdir(parents=True, exist_ok=True)
    args.json.parent.mkdir(parents=True, exist_ok=True)
    with args.csv.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(
            stream, fieldnames=list(rows[0]) if rows else ["name"]
        )
        writer.writeheader()
        writer.writerows(rows)
    summary = {
        "input": str(args.source),
        "total_lines": total_lines,
        "candidate_functions": len(rows),
        "auto_named_functions": sum(row["kind"] == "auto_named" for row in rows),
        "named_or_runtime_functions": sum(
            row["kind"] == "named_or_runtime" for row in rows
        ),
        "limitations": [
            "Heuristic signature detection; inspect results before relying on ranges.",
            "Does not infer original types, class ownership, calling conventions, or semantics.",
            "Does not compile or rewrite the decompiler output.",
        ],
    }
    args.json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
