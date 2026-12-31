#!/usr/bin/env python3
"""Regression tests for the decompilation function indexer."""
from pathlib import Path
import tempfile
import unittest

from index_decompilation import index


class FunctionIndexerTests(unittest.TestCase):
    def test_backtick_quoted_msvc_symbol_does_not_swallow_next_function(self):
        source_text = '''void FUN_00401000(void)

{
  *ptr = `public:_virtual_bool___thiscall_`public:_void___thiscall_UI_Game_c::do_quick_load(void)'::`29'::loadconfirm_s::exec(void)'::vftable;
  if (value == '\\0') {
    return;
  }
}

int FUN_00401010(void)

{
  return 1;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "sample.c"
            source.write_text(source_text, encoding="utf-8")
            rows, total_lines = index(source)

        self.assertEqual([row["name"] for row in rows], ["FUN_00401000", "FUN_00401010"])
        self.assertEqual(len(rows), 2)
        self.assertLess(rows[0]["end_line"], rows[1]["start_line"])


if __name__ == "__main__":
    unittest.main()
