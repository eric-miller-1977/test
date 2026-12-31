#!/usr/bin/env python3
"""Build a conservative direct-call graph from Ghidra-style FUN_ references."""
from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path

from index_decompilation import index, mask_non_code

CALL = re.compile(r"\b(FUN_[0-9A-Fa-f]+)\s*\(")


def analyze(source: Path):
    lines = source.read_text(encoding="utf-8", errors="replace").splitlines()
    functions, total_lines = index(source)
    known = {row["name"] for row in functions}
    edge_counts: Counter[tuple[str, str]] = Counter()
    edge_first_line: dict[tuple[str, str], int] = {}
    incoming: Counter[str] = Counter()
    outgoing_unique: Counter[str] = Counter()
    call_sites = resolved_sites = unresolved_sites = 0
    unresolved_targets: Counter[str] = Counter()

    for row in functions:
        caller = row["name"]
        state = {}
        body = "\n".join(lines[row["start_line"]:row["end_line"]])
        masked = "\n".join(mask_non_code(line, state) for line in body.splitlines())
        for match in CALL.finditer(masked):
            target = match.group(1)
            call_sites += 1
            if target not in known:
                unresolved_sites += 1
                unresolved_targets[target] += 1
                continue
            resolved_sites += 1
            edge = (caller, target)
            if edge not in edge_counts:
                outgoing_unique[caller] += 1
            edge_counts[edge] += 1
            incoming[target] += 1
            edge_first_line.setdefault(
                edge, row["start_line"] + masked[:match.start()].count("\n") + 1
            )

    edge_rows = [{
        "caller": caller,
        "callee": callee,
        "call_sites": count,
        "first_line": edge_first_line[(caller, callee)],
    } for (caller, callee), count in sorted(edge_counts.items())]

    function_rows = [{
        "function": row["name"],
        "start_line": row["start_line"],
        "end_line": row["end_line"],
        "outgoing_unique_calls": outgoing_unique[row["name"]],
        "incoming_call_sites": incoming[row["name"]],
    } for row in functions]
    top_called = sorted(
        function_rows,
        key=lambda row: (-row["incoming_call_sites"], row["function"])
    )[:50]
    unresolved_rows = [{
        "target": name,
        "call_sites": count,
    } for name, count in sorted(
        unresolved_targets.items(), key=lambda item: (-item[1], item[0])
    )]
    summary = {
        "input": str(source),
        "total_lines": total_lines,
        "indexed_functions": len(functions),
        "functions_with_outgoing_calls": sum(value > 0 for value in outgoing_unique.values()),
        "call_sites_to_FUN_symbols": call_sites,
        "resolved_call_sites": resolved_sites,
        "unresolved_call_sites": unresolved_sites,
        "unique_resolved_call_edges": len(edge_counts),
        "unique_unresolved_targets": len(unresolved_targets),
        "limitations": [
            "Only syntactic calls to FUN_... names are counted; indirect calls and vtable dispatch are not resolved.",
            "Targets absent from the heuristic function index are reported as unresolved, not guessed.",
            "Call edges show references in decompiler output, not necessarily runtime-reachable paths.",
        ],
    }
    return summary, edge_rows, function_rows, top_called, unresolved_rows


def write_csv(path: Path, rows: list[dict], fallback_fields: list[str]):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(
            stream, fieldnames=list(rows[0]) if rows else fallback_fields
        )
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--out-dir", type=Path, default=Path("docs"))
    args = parser.parse_args()
    summary, edges, functions, top_called, unresolved = analyze(args.source)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    write_csv(args.out_dir / "callgraph-edges.csv", edges,
              ["caller", "callee", "call_sites", "first_line"])
    write_csv(args.out_dir / "callgraph-functions.csv", functions,
              ["function", "start_line", "end_line", "outgoing_unique_calls", "incoming_call_sites"])
    write_csv(args.out_dir / "callgraph-top-called.csv", top_called,
              ["function", "start_line", "end_line", "outgoing_unique_calls", "incoming_call_sites"])
    write_csv(args.out_dir / "callgraph-unresolved-targets.csv", unresolved,
              ["target", "call_sites"])
    (args.out_dir / "callgraph-analysis-summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
