# KB executable decompilation — recovery workspace

This repository contains a preserved Ghidra-style decompilation of `kb.exe` and a first, reproducible navigation layer for studying it.

## Current state

- `kb.exe.cpp.c` is the original monolithic decompiler output. It is intentionally preserved unchanged.
- `tools/index_decompilation.py` generates a CSV function index and a JSON summary.
- The current source has 735,668 lines. The analyzer identified 1,956 likely function definitions; 1,951 use Ghidra-style `FUN_...` names. These are navigation candidates, not verified original source functions.

## Regenerate the index

```sh
python3 tools/index_decompilation.py kb.exe.cpp.c \
  --csv docs/function-index.csv \
  --json docs/function-index-summary.json
```

The script uses a conservative signature pattern and brace counting that ignores comments and quoted strings. It does not modify the decompiled source.

## Important limitations

This is **not yet recovered, buildable source code**. Decompiler output commonly contains synthetic names, guessed types, flattened class methods, unresolved globals, imported API declarations, and compiler/runtime artifacts.

- `undefined*`, `DAT_...`, `PTR_...`, `FUN_...`, and similar names must not be renamed or typed by guesswork.
- A function's source line range does not establish its original class, overload identity, or calling convention.
- The index is heuristic. Validate any range against the original file before editing it.
- The output is Windows-oriented (Win32 declarations/imports are present); a Linux build is not implied.
- No source semantics, algorithms, or missing assets have been reconstructed by this tooling.

## Recommended recovery sequence

1. Preserve the executable, original decompilation, hashes, and tool/version metadata.
2. Recover PE metadata: architecture, image base, sections, imports, exports, resources, compiler/runtime hints, and symbols if available.
3. Partition the analysis by address ranges and subsystem evidence (imports, strings, RTTI/vtables, call graph), not arbitrary line chunks.
4. Recover class layouts and virtual dispatch from RTTI/vtables before assigning C++ class ownership.
5. Replace synthetic names and guessed types only when supported by cross-references, call sites, constants, and behavior.
6. Build focused tests or harnesses for recovered routines; keep uncertain reconstructions clearly marked.

## Provenance

The source file is the user's uploaded `kb.exe.cpp.c`, already present in this repository at the time this workspace was prepared. This change adds documentation and indexing tools only; it does not replace or rewrite the dump.
