# KB executable decompilation — recovery workspace

This repository contains a preserved Ghidra-style decompilation of `kb.exe` and reproducible navigation and structural-analysis tools.

## Current state

- `kb.exe.cpp.c` is the original monolithic decompiler output. It is intentionally preserved unchanged.
- `tools/index_decompilation.py` generates a conservative function index.
- `tools/analyze_rtti.py` extracts observed RTTI references and dynamic-cast relationships.
- The source has 735,668 lines. The corrected indexer identifies 12,644 candidate function definitions: 12,121 named `FUN_...` and 523 other/runtime names. These remain heuristic navigation candidates, not verified original source functions.
- The RTTI pass identifies 111 referenced type names, 85 distinct source-to-target cast pairs, and 353 calls with two recognizable RTTI descriptors (including templated `LuaFuncArgs` types). The function indexer can associate 344 of those calls with candidate functions; 9 have no owner assigned by its signature heuristic.
- 364 indexed functions contain RTTI evidence.

## Regenerate the function index

```sh
python3 tools/index_decompilation.py kb.exe.cpp.c \
  --csv docs/function-index.csv \
  --json docs/function-index-summary.json
```

## Regenerate RTTI reports

```sh
python3 tools/analyze_rtti.py kb.exe.cpp.c --out-dir docs
```

This creates:

- `docs/rtti-classes.csv` — observed type names and reference counts.
- `docs/rtti-cast-edges.csv` — source and target descriptors passed to `__RTDynamicCast`, occurrence counts, and indexed function locations where assignable.
- `docs/function-rtti-references.csv` — indexed functions containing RTTI references.
- `docs/rtti-analysis-summary.json` — machine-readable totals and limitations.

Run the analyzer regression tests with:

```sh
python3 -m unittest discover -s tools -p 'test_*.py' -v
```

The tests include a regression for Ghidra's backtick/apostrophe-quoted MSVC symbols. The original indexer treated some of those apostrophes as the start of a C character literal and swallowed later function boundaries; the corrected scanner strips only valid one-character literals while still masking comments and ordinary strings.

## Interpreting the RTTI evidence

A recorded cast edge means the decompiled code passes the two descriptors to the runtime cast helper. It is useful evidence for class relationships and subsystem boundaries, but it is **not** proof that the source type directly inherits from the target type. Runtime casts may traverse multiple inheritance levels, and decompiler output may have incomplete or ambiguous type information.

The most frequently observed cast pairs include:

- `client_arena_actor_c` → `client_chesspiece_c` (57 observed casts).
- `client_c` → `client_arena_actor_c` (27).
- `gui_frameobject_c` → `gui_picture_c` (26).
- `LuaFuncArgs_c::Argument_t` → `LuaFuncArgs_c::ArgumentTyped_t<>` (19).
- `FrameObject_c` → `gui_frameobject_c` (17).

These are cast observations, not reconstructed inheritance declarations. Some cast sites remain unassigned to a function because their surrounding signature did not match the conservative indexer.

## Direct-call graph

Regenerate the direct-call reports with:

```sh
python3 tools/analyze_callgraph.py kb.exe.cpp.c --out-dir docs
```

The current pass found 71,748 syntactic calls to `FUN_...` symbols:

- 70,770 call sites resolve to indexed function candidates.
- 978 call sites target 229 names not present in the function index; these are reported as unresolved.
- 38,463 distinct caller-to-callee edges were identified across 9,586 functions with outgoing direct calls.

The most frequently referenced indexed targets include `FUN_00403380` (4,317 call sites), `FUN_00403dd0` (4,256), `FUN_00678820` (3,518), and `FUN_00403a60` (2,353). These are useful starting points for identifying shared runtime helpers, but call frequency alone does not establish semantic importance.

The analyzer creates:

- `docs/callgraph-edges.csv` — caller/callee pairs and call-site counts.
- `docs/callgraph-functions.csv` — per-function incoming and outgoing call metrics.
- `docs/callgraph-top-called.csv` — the 50 most frequently called indexed functions.
- `docs/callgraph-unresolved-targets.csv` — unresolved target names and counts.
- `docs/callgraph-analysis-summary.json` — machine-readable totals and limitations.

This graph covers only syntactic direct calls written as `FUN_...`. It does not resolve indirect calls, virtual dispatch, function pointers, or runtime reachability.

## Important limitations

This is **not yet recovered, buildable source code**. Decompiler output commonly contains synthetic names, guessed types, flattened class methods, unresolved globals, imported API declarations, and compiler/runtime artifacts.

- `undefined*`, `DAT_...`, `PTR_...`, `FUN_...`, and similar names must not be renamed or typed by guesswork.
- A function's source line range does not establish its original class, overload identity, or calling convention.
- Function and RTTI reports use conservative heuristics. Validate any range against the original file before editing it.
- The output is Windows-oriented (Win32 declarations/imports are present); a Linux build is not implied.
- No source semantics, algorithms, or missing assets have been reconstructed by this tooling.

## Recommended recovery sequence

1. Preserve the executable, original decompilation, hashes, and tool/version metadata.
2. Recover PE metadata: architecture, image base, sections, imports, exports, resources, compiler/runtime hints, and symbols if available.
3. Use RTTI and dynamic-cast references to prioritize likely class families; validate class layouts and virtual dispatch before assigning class ownership.
4. Partition analysis by address ranges and subsystem evidence (imports, strings, RTTI/vtables, call graph), not arbitrary line chunks.
5. Replace synthetic names and guessed types only when supported by cross-references, call sites, constants, and behavior.
6. Build focused tests or harnesses for recovered routines; keep uncertain reconstructions clearly marked.

## Provenance

The source file is the user's uploaded `kb.exe.cpp.c`, already present in this repository. These tools and reports are additive; they do not replace or rewrite the original dump.
