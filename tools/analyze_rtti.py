#!/usr/bin/env python3
"""Extract conservative RTTI references and dynamic-cast relationships from Ghidra C output.

The report records observed references only. A successful __RTDynamicCast call
is evidence of a runtime cast request, not proof of a complete inheritance graph.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path

SIGNATURE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_ *:&<>]*?)[ ]+([A-Za-z_][A-Za-z0-9_:]*)[(](.*)[)][ ]*$"
)
RTTI_REF = re.compile(r"&([A-Za-z_][A-Za-z0-9_:<> ,]*)::RTTI_Type_Descriptor")
DYNAMIC_CAST = re.compile(r"___RTDynamicCast\s*\(([^;]*?)\);", re.S)
CHAR_LITERAL = re.compile(r"'(?:\\.|[^'\\])'")


def mask_non_code(line: str, state: dict) -> str:
    # Ghidra emits demangled MSVC symbols with backtick/apostrophe quoting. Those
    # apostrophes are not C character literals, so strip only valid one-char literals.
    line = CHAR_LITERAL.sub(lambda match: " " * len(match.group(0)), line)
    out: list[str] = []
    i, n = 0, len(line)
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


def function_ranges(lines: list[str]):
    """Yield conservative top-level function ranges matching the indexer heuristic."""
    i = 0
    while i < len(lines) - 2:
        line = lines[i]
        match = SIGNATURE.match(line) if line and not line[0].isspace() else None
        if not match or lines[i + 1].strip() or lines[i + 2].strip() != "{":
            i += 1
            continue
        state: dict = {}
        depth = 0
        end = len(lines) - 1
        for j in range(i + 2, len(lines)):
            code = mask_non_code(lines[j], state)
            depth += code.count("{") - code.count("}")
            if depth == 0:
                end = j
                break
        yield match.group(2), i + 1, end + 1, "\n".join(lines[i + 2:end + 1])
        i = end + 1


def write_csv(path: Path, fields: list[str], rows: list[dict]):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def analyze(source: Path):
    lines = source.read_text(encoding="utf-8", errors="replace").splitlines()
    functions = list(function_ranges(lines))
    class_refs: Counter[str] = Counter()
    cast_edges: Counter[tuple[str, str]] = Counter()
    edge_lines: dict[tuple[str, str], int] = {}
    edge_functions: dict[tuple[str, str], set[str]] = defaultdict(set)
    function_rows = []
    function_cast_counts: Counter[str] = Counter()

    for name, start, end, body in functions:
        for class_name in RTTI_REF.findall(body):
            class_refs[class_name] += 1

    # Scan the complete file so casts in functions missed by the conservative
    # signature heuristic are still counted; leave their owner explicitly blank.
    full_text = "\n".join(lines)
    function_starts = [start for _name, start, _end, _body in functions]
    line_offsets = [0]
    line_offsets.extend(match.end() for match in re.finditer("\n", full_text))
    for match in DYNAMIC_CAST.finditer(full_text):
        names = RTTI_REF.findall(match.group(1))
        if len(names) >= 2:
            source_type, target_type = names[-2], names[-1]
            edge = (source_type, target_type)
            cast_edges[edge] += 1
            line_number = bisect_right(line_offsets, match.start())
            edge_lines.setdefault(edge, line_number)
            function_index = bisect_right(function_starts, line_number) - 1
            owner = ""
            if function_index >= 0:
                candidate = functions[function_index]
                if line_number <= candidate[2]:
                    owner = candidate[0]
            if owner:
                edge_functions[edge].add(owner)
                function_cast_counts[owner] += 1

    for name, start, end, body in functions:
        refs = sorted(set(RTTI_REF.findall(body)))
        local_casts = function_cast_counts[name]
        if refs or local_casts:
            function_rows.append({
                "function": name,
                "start_line": start,
                "end_line": end,
                "rtti_types": ";".join(refs),
                "recognized_dynamic_casts": local_casts,
            })

    all_refs = list(RTTI_REF.finditer(full_text))
    all_classes = sorted({match.group(1) for match in all_refs} | set(class_refs))
    class_rows = []
    for class_name in all_classes:
        occurrences = len(re.findall(
            r"&" + re.escape(class_name) + r"::RTTI_Type_Descriptor", full_text
        ))
        line = next((idx for idx, value in enumerate(lines, 1)
                     if f"&{class_name}::RTTI_Type_Descriptor" in value), None)
        class_rows.append({
            "class_name": class_name,
            "reference_occurrences": occurrences,
            "references_inside_indexed_functions": class_refs[class_name],
            "observed_as_cast_source": sum(
                count for (src, _), count in cast_edges.items() if src == class_name
            ),
            "observed_as_cast_target": sum(
                count for (_, dst), count in cast_edges.items() if dst == class_name
            ),
            "first_reference_line": line or "",
        })

    edge_rows = [{
        "source_type": src,
        "target_type": dst,
        "occurrences": count,
        "first_line": edge_lines[(src, dst)],
        "functions": ";".join(sorted(edge_functions[(src, dst)])),
    } for (src, dst), count in sorted(cast_edges.items())]

    assigned_casts = sum(function_cast_counts.values())
    summary = {
        "input": str(source),
        "total_lines": len(lines),
        "indexed_function_candidates": len(functions),
        "unique_rtti_types": len(all_classes),
        "unique_dynamic_cast_edges": len(cast_edges),
        "recognized_dynamic_cast_occurrences": sum(cast_edges.values()),
        "casts_assigned_to_indexed_functions": assigned_casts,
        "casts_without_indexed_function_owner": sum(cast_edges.values()) - assigned_casts,
        "functions_with_rtti_evidence": len(function_rows),
        "limitations": [
            "RTTI references are observed evidence, not a complete class inventory.",
            "Dynamic-cast edges record source and target descriptors passed to __RTDynamicCast; they do not prove direct inheritance.",
            "The function boundaries use the same conservative heuristic as the function indexer.",
            "No class layouts, vtable slot meanings, or original source names are inferred.",
        ],
    }
    return summary, class_rows, edge_rows, function_rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--out-dir", type=Path, default=Path("docs"))
    args = parser.parse_args()
    summary, classes, edges, functions = analyze(args.source)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    write_csv(args.out_dir / "rtti-classes.csv",
              list(classes[0]) if classes else ["class_name"], classes)
    write_csv(args.out_dir / "rtti-cast-edges.csv",
              list(edges[0]) if edges else ["source_type"], edges)
    write_csv(args.out_dir / "function-rtti-references.csv",
              list(functions[0]) if functions else ["function"], functions)
    (args.out_dir / "rtti-analysis-summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
