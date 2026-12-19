"""Tests for WhyBranch's differential engine: ASLR rebasing, loop folding, alignment, scoring, back-slicing, and performance."""

from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from whybranch.engine.differ import diff_traces
from whybranch.models import DiffOptions, Trace, TraceEvent
from whybranch.parsers import load_trace

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class TestDifferentialEngine(unittest.TestCase):
    def test_flagship_x86_aslr_loop_noise_and_backslice(self) -> None:
        ta = load_trace(EXAMPLES / "x86_item_check" / "run_a_fail.jsonl")
        tb = load_trace(EXAMPLES / "x86_item_check" / "run_b_ok.jsonl")

        res = diff_traces(ta, tb, DiffOptions(label_a="Run A (Blocked)", label_b="Run B (Used)"))

        # 1. Auto-detected exact ASLR slide 0x50000 without any module table!
        self.assertEqual(res.aslr_slide, 0x50000)

        # 2. Loop folded cleanly in both runs (4x vs 6x scan_inventory_slot)
        self.assertGreaterEqual(res.loops_folded_a, 1)
        self.assertGreaterEqual(res.loops_folded_b, 1)

        # 3. Primary (#1) ranked divergence MUST be the terminal `can_use_item` branch,
        #    NOT the small reconverging `log_debug_cache` noise bubble!
        self.assertGreaterEqual(len(res.divergences), 2)
        top = res.divergences[0]
        self.assertEqual(top.kind, "terminal_divergence")
        self.assertIn("cmp byte ptr [rcx+0x44], 1", top.one_liner)
        self.assertIn("jumped", top.one_liner)
        self.assertIn("fell through", top.one_liner)
        self.assertIn("0x00", top.one_liner)
        self.assertIn("0x01", top.one_liner)

        # 4. State deltas pinpoint [rcx+0x44] and ZF flag!
        delta_names = [d.name for d in top.state_deltas]
        self.assertIn("[rcx+0x44]", delta_names)
        self.assertIn("ZF", delta_names)

        # 5. Secondary divergence is the small reconverging log_debug_cache bubble with lower score
        secondary = res.divergences[1]
        self.assertTrue(secondary.reconverged)
        self.assertLess(secondary.score, top.score)

        # 6. Call-tree diff catches err_cannot_use_item vs use_item_effect
        only_a_fns = {x["function"] for x in res.call_tree_diff.only_in_a}
        only_b_fns = {x["function"] for x in res.call_tree_diff.only_in_b}
        self.assertIn("err_cannot_use_item", only_a_fns)
        self.assertIn("use_item_effect", only_b_fns)

    def test_stripped_ip_delta_aslr_detection(self) -> None:
        """Traces with NO symbols and NO disassembly must still auto-rebase via IP-delta fingerprints!"""
        offsets = [0x1000, 0x1004, 0x1007, 0x100B, 0x1010, 0x1014, 0x1018, 0x101C]
        ev_a = [TraceEvent(seq=i, address=0x14000000 + off) for i, off in enumerate(offsets)]
        ev_a.append(TraceEvent(seq=len(ev_a), address=0x14000000 + 0x1090))  # diverge A

        slide = 0x370000  # page-aligned ASLR slide
        ev_b = [TraceEvent(seq=i, address=0x14000000 + slide + off) for i, off in enumerate(offsets)]
        ev_b.append(TraceEvent(seq=len(ev_b), address=0x14000000 + slide + 0x1020))  # diverge B

        ta = Trace(name="stripped_a", events=ev_a)
        tb = Trace(name="stripped_b", events=ev_b)
        res = diff_traces(ta, tb)

        self.assertEqual(res.aslr_slide, slide)
        self.assertEqual(len(res.divergences), 1)
        self.assertEqual(res.divergences[0].fork_seq_a, len(offsets) - 1)

    def test_tenet_and_drcov_and_gdb_demos(self) -> None:
        # Tenet
        res_t = diff_traces(
            load_trace(EXAMPLES / "tenet_protocol_check" / "run_a_reject.trace"),
            load_trace(EXAMPLES / "tenet_protocol_check" / "run_b_accept.trace"),
        )
        self.assertEqual(len(res_t.divergences), 1)
        self.assertIn("test cl, 0x04", res_t.divergences[0].one_liner)
        # Causal back-slice must trace rcx back to movzx ecx, byte ptr [rbx+0xc]
        chain_insns = [c.instruction for c in res_t.divergences[0].causal_chain]
        self.assertTrue(any("movzx ecx" in s for s in chain_insns))

        # drcov (different ASLR bases resolved via Module Table)
        res_d = diff_traces(
            load_trace(EXAMPLES / "drcov_parser" / "run_a_error.drcov"),
            load_trace(EXAMPLES / "drcov_parser" / "run_b_valid.drcov"),
        )
        self.assertEqual(len(res_d.divergences), 1)
        self.assertIn("parser.exe+0x105c", res_d.divergences[0].one_liner)

        # GDB
        res_g = diff_traces(
            load_trace(EXAMPLES / "gdb_feature_gate" / "run_a_denied.log"),
            load_trace(EXAMPLES / "gdb_feature_gate" / "run_b_allowed.log"),
        )
        self.assertEqual(len(res_g.divergences), 1)
        self.assertIn("test eax,eax", res_g.divergences[0].one_liner)

    def test_include_loop_variances_flag(self) -> None:
        ta = load_trace(EXAMPLES / "x86_item_check" / "run_a_fail.jsonl")
        tb = load_trace(EXAMPLES / "x86_item_check" / "run_b_ok.jsonl")
        res = diff_traces(ta, tb, DiffOptions(include_loop_variances=True))
        kinds = {d.kind for d in res.divergences}
        self.assertIn("loop_variance", kinds)

    def test_large_trace_performance_50k_steps(self) -> None:
        """Aligning 50,000 instructions (with loops + single terminal divergence) must finish rapidly."""
        events_a: list[TraceEvent] = []
        events_b: list[TraceEvent] = []
        seq = 0
        # 500 unique setup steps
        for i in range(500):
            events_a.append(TraceEvent(seq=seq, address=0x10000 + i * 4, mnemonic="nop", disasm="nop"))
            events_b.append(TraceEvent(seq=seq, address=0x10000 + i * 4, mnemonic="nop", disasm="nop"))
            seq += 1
        # Big 48,000-step loop (12,000 iterations * 4 insns in A, 12,050 iterations in B)
        for it in range(12_000):
            for k in range(4):
                events_a.append(TraceEvent(seq=len(events_a), address=0x20000 + k * 4, mnemonic="add", disasm="add eax, 1"))
        for it in range(12_050):
            for k in range(4):
                events_b.append(TraceEvent(seq=len(events_b), address=0x20000 + k * 4, mnemonic="add", disasm="add eax, 1"))
        # 500 shared post-loop steps ending in branch
        for i in range(500):
            events_a.append(TraceEvent(seq=len(events_a), address=0x30000 + i * 4, mnemonic="nop", disasm="nop"))
            events_b.append(TraceEvent(seq=len(events_b), address=0x30000 + i * 4, mnemonic="nop", disasm="nop"))
        events_a.append(TraceEvent(seq=len(events_a), address=0x31000, mnemonic="cmp", operands="eax, 1", disasm="cmp eax, 1", regs={"eax": 0}))
        events_b.append(TraceEvent(seq=len(events_b), address=0x31000, mnemonic="cmp", operands="eax, 1", disasm="cmp eax, 1", regs={"eax": 1}))
        events_a.append(TraceEvent(seq=len(events_a), address=0x31004, mnemonic="jne", operands="0x32000", disasm="jne 0x32000", regs={"eax": 0}))
        events_b.append(TraceEvent(seq=len(events_b), address=0x31004, mnemonic="jne", operands="0x32000", disasm="jne 0x32000", regs={"eax": 1}))
        events_a.append(TraceEvent(seq=len(events_a), address=0x32000, mnemonic="ret", disasm="ret"))
        events_b.append(TraceEvent(seq=len(events_b), address=0x31006, mnemonic="ret", disasm="ret"))

        t0 = time.perf_counter()
        res = diff_traces(Trace(name="50k_a", events=events_a), Trace(name="50k_b", events=events_b))
        elapsed = time.perf_counter() - t0

        self.assertLess(elapsed, 3.0, f"50k diff took too long: {elapsed:.2f}s")
        self.assertEqual(len(res.divergences), 1)
        self.assertIn("0x31000", res.divergences[0].one_liner.lower())
        self.assertGreater(res.stripped_identical_pct, 99.0)


if __name__ == "__main__":
    unittest.main()
