"""Tests for live Python recorder and all debugger recorder templates."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from whybranch.engine.differ import diff_traces
from whybranch.models import DiffOptions
from whybranch.parsers import load_trace
from whybranch.recorders import SUPPORTED_RECORDERS, generate_recorder_script, record_python_script

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class TestRecorders(unittest.TestCase):
    def test_live_python_checkout_diff(self) -> None:
        script = EXAMPLES / "python_order_checkout" / "checkout.py"
        with tempfile.TemporaryDirectory(prefix="wb_test_") as td:
            pa = Path(td) / "alice.jsonl"
            pb = Path(td) / "bob.jsonl"
            rc_a = record_python_script(script, ["--user", "alice", "--coupon", "SAVE20"], pa)
            rc_b = record_python_script(script, ["--user", "bob", "--coupon", "SAVE20"], pb)

            self.assertEqual(rc_a, 1)
            self.assertEqual(rc_b, 0)

            ta = load_trace(pa, name="alice")
            tb = load_trace(pb, name="bob")
            self.assertTrue(ta.is_source_trace)
            self.assertGreater(len(ta.events), 15)

            res = diff_traces(ta, tb, DiffOptions(label_a="Alice (Fail)", label_b="Bob (Success)"))
            self.assertGreaterEqual(len(res.divergences), 1)
            top = res.divergences[0]
            # Must pinpoint `if not eligible:` in evaluate_coupon_eligibility
            self.assertIn("eligible", top.one_liner)
            delta_map = {d.name: (d.value_a, d.value_b) for d in top.state_deltas}
            self.assertEqual(delta_map.get("eligible"), ("False", "True"))
            self.assertEqual(delta_map.get("user.account_age_days"), ("12", "45"))

    def test_all_recorder_templates_generate_cleanly(self) -> None:
        for tool in SUPPORTED_RECORDERS:
            code = generate_recorder_script(tool, target="check_auth", max_steps=5000, output="out.jsonl")
            self.assertIn("check_auth", code)
            self.assertGreater(len(code), 150)

        with self.assertRaises(ValueError):
            generate_recorder_script("nonexistent_debugger")


if __name__ == "__main__":
    unittest.main()
