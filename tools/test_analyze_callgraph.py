#!/usr/bin/env python3
"""Regression tests for direct-call graph extraction."""
from pathlib import Path
import tempfile
import unittest

from analyze_callgraph import analyze


class CallGraphTests(unittest.TestCase):
    def test_counts_direct_calls_and_ignores_comments_and_strings(self):
        source_text = '''int FUN_00401000(void)

{
  FUN_00401010();
  FUN_00401010();
  FUN_0040dead();
  // FUN_0040bad0();
  const char *s = "FUN_0040bad1()";
  return 0;
}

int FUN_00401010(void)

{
  return 1;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "sample.c"
            source.write_text(source_text, encoding="utf-8")
            summary, edges, functions, top_called, unresolved = analyze(source)

        self.assertEqual(summary["indexed_functions"], 2)
        self.assertEqual(summary["call_sites_to_FUN_symbols"], 3)
        self.assertEqual(summary["resolved_call_sites"], 2)
        self.assertEqual(summary["unresolved_call_sites"], 1)
        self.assertEqual(summary["unique_resolved_call_edges"], 1)
        self.assertEqual(edges[0]["caller"], "FUN_00401000")
        self.assertEqual(edges[0]["callee"], "FUN_00401010")
        self.assertEqual(edges[0]["call_sites"], 2)
        self.assertEqual(functions[0]["outgoing_unique_calls"], 1)
        self.assertEqual(unresolved[0]["target"], "FUN_0040dead")


if __name__ == "__main__":
    unittest.main()
