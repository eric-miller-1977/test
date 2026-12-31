#!/usr/bin/env python3
"""Small regression tests for the RTTI report generator."""
from pathlib import Path
import tempfile
import unittest

from analyze_rtti import analyze


class RttiAnalyzerTests(unittest.TestCase):
    def test_detects_cast_and_ignores_braces_in_comments_and_strings(self):
        source_text = '''int FUN_00401000(int value)

{
  const char *text = "a } brace";
  /* a fake closing brace: } */
  int *label = `public:_void___thiscall_type_c::method()'::__l44::vftable;
  return ___RTDynamicCast(value,0,&Base_c::RTTI_Type_Descriptor,
                          &Derived_c::RTTI_Type_Descriptor,0);
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "sample.c"
            source.write_text(source_text, encoding="utf-8")
            summary, classes, edges, functions = analyze(source)

        self.assertEqual(summary["indexed_function_candidates"], 1)
        self.assertEqual(summary["unique_rtti_types"], 2)
        self.assertEqual(summary["unique_dynamic_cast_edges"], 1)
        self.assertEqual(summary["recognized_dynamic_cast_occurrences"], 1)
        self.assertEqual(summary["casts_assigned_to_indexed_functions"], 1)
        self.assertEqual(summary["casts_without_indexed_function_owner"], 0)
        self.assertEqual(edges[0]["source_type"], "Base_c")
        self.assertEqual(edges[0]["target_type"], "Derived_c")
        self.assertEqual(functions[0]["function"], "FUN_00401000")

    def test_does_not_invent_cast_edge_from_single_descriptor(self):
        source_text = '''int FUN_00402000(void)

{
  return ___RTDynamicCast(0,0,&Only_c::RTTI_Type_Descriptor,0,0);
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "sample.c"
            source.write_text(source_text, encoding="utf-8")
            summary, classes, edges, functions = analyze(source)

        self.assertEqual(summary["unique_rtti_types"], 1)
        self.assertEqual(summary["recognized_dynamic_cast_occurrences"], 0)
        self.assertEqual(edges, [])


if __name__ == "__main__":
    unittest.main()
