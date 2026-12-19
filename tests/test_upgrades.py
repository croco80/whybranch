"""Tests for Multi-Run Consensus Diffing, Universal Symbol/PE/ELF Enrichment, Live Capture, and Intel PT."""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from whybranch.engine.consensus import consensus_diff_traces
from whybranch.engine.differ import diff_traces
from whybranch.mcp_server import WhyBranchMCPServer
from whybranch.models import DiffOptions
from whybranch.parsers import load_trace
from whybranch.recorders.capture import (
    build_capture_plan,
    capture_and_diff,
    detect_available_backends,
)
from whybranch.symbols import load_symbols

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def _build_synthetic_pe64_dll() -> bytes:
    """Build a minimal valid PE32+ DLL image with an Export Directory containing 2 functions."""
    buf = bytearray(0x600)
    # DOS header: MZ + e_lfanew = 0x80
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    # PE header at 0x80
    pe = 0x80
    buf[pe : pe + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, pe + 4, 0x8664)  # AMD64
    struct.pack_into("<H", buf, pe + 6, 1)       # 1 section
    opt_size = 240
    struct.pack_into("<H", buf, pe + 20, opt_size)
    # Optional Header PE32+ at pe + 24
    opt = pe + 24
    struct.pack_into("<H", buf, opt, 0x20B)
    # Export DataDirectory at opt + 112: RVA=0x1000, size=0x200
    struct.pack_into("<II", buf, opt + 112, 0x1000, 0x200)
    # Section header #0 at opt + opt_size: .edata vaddr=0x1000, vsize=0x400, raw_size=0x400, raw_ptr=0x200
    sec = opt + opt_size
    buf[sec : sec + 6] = b".edata"
    struct.pack_into("<IIII", buf, sec + 8, 0x400, 0x1000, 0x400, 0x200)

    # Export directory at raw 0x200 (RVA 0x1000)
    ed = 0x200
    struct.pack_into("<I", buf, ed + 20, 2)       # NumberOfFunctions = 2
    struct.pack_into("<I", buf, ed + 24, 2)       # NumberOfNames = 2
    struct.pack_into("<I", buf, ed + 28, 0x1040)  # AddressOfFunctions RVA -> raw 0x240
    struct.pack_into("<I", buf, ed + 32, 0x1050)  # AddressOfNames RVA -> raw 0x250
    struct.pack_into("<I", buf, ed + 36, 0x1060)  # AddressOfNameOrdinals RVA -> raw 0x260

    # Function RVAs at raw 0x240
    struct.pack_into("<II", buf, 0x240, 0x2930, 0x2A48)
    # Name RVAs at raw 0x250 -> strings at raw 0x280 (RVA 0x1080) and raw 0x2A0 (RVA 0x10A0)
    struct.pack_into("<II", buf, 0x250, 0x1080, 0x10A0)
    # Ordinals at raw 0x260
    struct.pack_into("<HH", buf, 0x260, 0, 1)

    buf[0x280 : 0x280 + 13] = b"can_use_item\x00"
    buf[0x2A0 : 0x2A0 + 20] = b"err_cannot_use_item\x00"
    return bytes(buf)


def _build_synthetic_elf64() -> bytes:
    """Build a minimal valid ELF64 binary with .symtab and .strtab containing 2 functions."""
    # Layout:
    # 0x000..0x040: ELF64 header (64 bytes)
    # 0x040..0x100: 3 section headers (null, .symtab, .strtab) * 64 bytes = 192 bytes
    # 0x100..0x148: .symtab (3 entries * 24 bytes: null + 2 funcs)
    # 0x160..0x1A0: .strtab
    buf = bytearray(0x200)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # ELF64
    buf[5] = 1  # little-endian
    struct.pack_into("<Q", buf, 40, 0x40)  # e_shoff
    struct.pack_into("<HH", buf, 58, 64, 3)  # e_shentsize=64, e_shnum=3

    # Section 1 (.symtab): sh_type=2, offset=0x100, size=72, link=2, entsize=24
    struct.pack_into("<IIQQQQIIQQ", buf, 0x40 + 64, 0, 2, 0, 0, 0x100, 72, 2, 0, 8, 24)
    # Section 2 (.strtab): sh_type=3, offset=0x160, size=64
    struct.pack_into("<IIQQQQIIQQ", buf, 0x40 + 128, 0, 3, 0, 0, 0x160, 64, 0, 0, 1, 0)

    # Strings in .strtab
    strtab = b"\x00check_feature\x00feature_denied\x00"
    buf[0x160 : 0x160 + len(strtab)] = strtab

    # Sym 1: check_feature @ 0x51a0 size 0x30 (STT_FUNC=2, shndx=1)
    struct.pack_into("<IBBHQQ", buf, 0x100 + 24, 1, 0x12, 0, 1, 0x51A0, 0x30)
    # Sym 2: feature_denied @ 0x51d0 size 0x10
    struct.pack_into("<IBBHQQ", buf, 0x100 + 48, 15, 0x12, 0, 1, 0x51D0, 0x10)
    return bytes(buf)


class TestUpgrades(unittest.TestCase):
    def test_symbols_json_dd64_map_nm_pe_elf_and_enrichment(self) -> None:
        # 1. JSON symbol map + struct-field annotation on flagship x86 demo
        ta = load_trace(EXAMPLES / "x86_item_check" / "run_a_fail.jsonl")
        tb = load_trace(EXAMPLES / "x86_item_check" / "run_b_ok.jsonl")
        res = diff_traces(
            ta,
            tb,
            DiffOptions(symbol_paths=[str(EXAMPLES / "x86_item_check" / "game.symbols.json")]),
        )
        self.assertIn("ItemState.is_ready", res.divergences[0].one_liner)

        # 2. JSON symbol enrichment on stripped DynamoRIO drcov trace
        da = load_trace(EXAMPLES / "drcov_parser" / "run_a_error.drcov")
        db = load_trace(EXAMPLES / "drcov_parser" / "run_b_valid.drcov")
        dres = diff_traces(
            da,
            db,
            DiffOptions(symbol_paths=[str(EXAMPLES / "drcov_parser" / "parser.symbols.json")]),
        )
        self.assertIn("verify_chunk_crc", dres.divergences[0].one_liner)
        only_a = {x["function"] for x in dres.call_tree_diff.only_in_a}
        only_b = {x["function"] for x in dres.call_tree_diff.only_in_b}
        self.assertIn("err_corrupt_header", only_a)
        self.assertIn("decode_payload", only_b)

        # 3. x64dbg .dd64, MSVC .map, GNU nm, binary PE32+ DLL, binary ELF64
        with tempfile.TemporaryDirectory(prefix="wb_sym_") as td:
            td_p = Path(td)
            dd64 = td_p / "game.dd64"
            dd64.write_text(json.dumps({"labels": [{"module": "game.exe", "address": "0x2a10", "text": "check_ready_flag"}]}), encoding="utf-8")

            msvc_map = td_p / "game.map"
            msvc_map.write_text(
                " Preferred load address is 0000000140000000\n"
                " 0001:00001930  can_use_item_map  0000000140002930 f  item.obj\n",
                encoding="utf-8",
            )

            nm_file = td_p / "app.nm"
            nm_file.write_text("0000000000001050 0000000000000020 T verify_crc_nm\n", encoding="utf-8")

            pe_file = td_p / "game.dll"
            pe_file.write_bytes(_build_synthetic_pe64_dll())

            elf_file = td_p / "libapp.so"
            elf_file.write_bytes(_build_synthetic_elf64())

            t_dd = load_symbols([dd64])
            self.assertEqual(t_dd.lookup(address=0, offset=0x2A10, module="game.exe"), "check_ready_flag")

            t_map = load_symbols([msvc_map])
            self.assertEqual(t_map.lookup(address=0, offset=0x2930), "can_use_item_map")

            t_nm = load_symbols([nm_file])
            self.assertEqual(t_nm.lookup(address=0, offset=0x105C), "verify_crc_nm+0xc")

            t_pe = load_symbols([pe_file])
            self.assertEqual(t_pe.lookup(address=0, offset=0x2930, module="game.dll"), "can_use_item")
            self.assertEqual(t_pe.lookup(address=0, offset=0x2A48, module="game.dll"), "err_cannot_use_item")

            t_elf = load_symbols([elf_file])
            self.assertEqual(t_elf.lookup(address=0, offset=0x51AC, module="libapp.so"), "check_feature+0xc")
            self.assertEqual(t_elf.lookup(address=0, offset=0x51D0, module="libapp.so"), "feature_denied")

    def test_consensus_n_vs_m_eliminates_all_flaky_branches(self) -> None:
        cdir = EXAMPLES / "x86_consensus_flaky"
        fails = [load_trace(cdir / f"fail_{i}.jsonl") for i in (1, 2, 3)]
        oks = [load_trace(cdir / f"ok_{i}.jsonl") for i in (1, 2, 3)]

        cres = consensus_diff_traces(
            fails,
            oks,
            DiffOptions(symbol_paths=[str(EXAMPLES / "x86_item_check" / "game.symbols.json")]),
        )

        # 3x3 = 9 cross-pairs, 2 intra-fail + 2 intra-ok checks
        self.assertEqual(cres.total_cross_pairs, 9)
        self.assertEqual(cres.intra_fail_pairs, 2)
        self.assertEqual(cres.intra_ok_pairs, 2)

        # All 3 flaky branches MUST be eliminated!
        flaky_syms = {f["symbol"] for f in cres.eliminated_flaky}
        self.assertIn("check_timer_tick", flaky_syms)
        self.assertIn("gc_poll_step", flaky_syms)
        self.assertIn("cache_lookup_item", flaky_syms)

        # Only the true deterministic branch survives with 100% (9/9) consensus & disjoint invariant!
        self.assertEqual(len(cres.consensus_divergences), 1)
        top = cres.consensus_divergences[0]
        self.assertEqual(top.pairs_matched, 9)
        self.assertEqual(top.consistency_pct, 100.0)
        self.assertTrue(top.outcome_deterministic)
        self.assertIn("ItemState.is_ready", top.one_liner)
        inv_map = {inv.name: inv for inv in top.state_invariants}
        ready_inv = next(inv for name, inv in inv_map.items() if "ItemState.is_ready" in name)
        self.assertTrue(ready_inv.disjoint)
        self.assertEqual(ready_inv.fail_values, ["0x00"])
        self.assertEqual(ready_inv.ok_values, ["0x01"])

    def test_live_capture_backends_plans_and_execution(self) -> None:
        backends = detect_available_backends()
        self.assertTrue(backends["python"]["available"])
        for b in ("python", "gdb", "lldb", "frida", "drrun", "perf", "rr"):
            plan = build_capture_plan(b, ["./app", "--flag"], "out.jsonl", target="check_fn", max_steps=1000)
            self.assertEqual(plan.backend, b)
            self.assertGreater(len(plan.command), 0)

        script = str(EXAMPLES / "python_order_checkout" / "checkout.py")
        _ta, _tb, res, rc_a, rc_b = capture_and_diff(
            [script, "--user", "alice", "--coupon", "SAVE20"],
            [script, "--user", "bob", "--coupon", "SAVE20"],
            backend="auto",
        )
        self.assertEqual(rc_a, 1)
        self.assertEqual(rc_b, 0)
        self.assertIn("eligible", res.divergences[0].one_liner)

    def test_intel_pt_perf_script_parser(self) -> None:
        pt_a = (
            "myapp 1234 [000] 10.001: 1 branches: 5555555551a0 check_feature+0x0 (/bin/myapp) => 5555555551ac check_feature+0xc (/bin/myapp)\n"
            "myapp 1234 [000] 10.002: 1 branches: 5555555551ac check_feature+0xc (/bin/myapp) => 5555555551d0 feature_denied+0x0 (/bin/myapp)\n"
        )
        pt_b = (
            "myapp 1234 [000] 20.001: 1 branches: 5555555551a0 check_feature+0x0 (/bin/myapp) => 5555555551ac check_feature+0xc (/bin/myapp)\n"
            "myapp 1234 [000] 20.002: 1 branches: 5555555551ac check_feature+0xc (/bin/myapp) => 5555555551ae feature_allowed+0x0 (/bin/myapp)\n"
        )
        ta = load_trace(pt_a.encode("utf-8"), name="pt_a.log")
        tb = load_trace(pt_b.encode("utf-8"), name="pt_b.log")
        self.assertEqual(ta.format, "perf-pt")
        res = diff_traces(ta, tb)
        self.assertEqual(len(res.divergences), 1)
        self.assertIn("check_feature", res.divergences[0].one_liner)

    def test_new_cli_and_mcp_tools(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")

        # CLI: demo --kind consensus
        p1 = subprocess.run(
            [sys.executable, "-m", "whybranch", "demo", "--kind", "consensus", "--format", "ai"],
            cwd=str(ROOT), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
        )
        self.assertEqual(p1.returncode, 0, p1.stderr)
        self.assertIn("100% consensus", p1.stdout)
        self.assertIn("ItemState.is_ready", p1.stdout)

        # CLI: capture --list-backends & --dry-run
        p2 = subprocess.run(
            [sys.executable, "-m", "whybranch", "capture", "--list-backends"],
            cwd=str(ROOT), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
        )
        self.assertEqual(p2.returncode, 0, p2.stderr)
        self.assertIn("python", p2.stdout)

        p3 = subprocess.run(
            [sys.executable, "-m", "whybranch", "capture", "--backend", "gdb", "--dry-run", "--a", "./app --fail", "--b", "./app --ok", "--format", "json"],
            cwd=str(ROOT), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
        )
        self.assertEqual(p3.returncode, 0, p3.stderr)
        self.assertEqual(json.loads(p3.stdout)["plan_a"]["backend"], "gdb")

        # MCP: consensus_diff_traces, inspect_symbols, capture_traces
        srv = WhyBranchMCPServer()
        cdir = EXAMPLES / "x86_consensus_flaky"
        mc_resp = srv.handle_message({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "consensus_diff_traces",
                "arguments": {
                    "fail_traces": [str(cdir / f"fail_{i}.jsonl") for i in (1, 2, 3)],
                    "ok_traces": [str(cdir / f"ok_{i}.jsonl") for i in (1, 2, 3)],
                    "symbols": [str(EXAMPLES / "x86_item_check" / "game.symbols.json")],
                },
            },
        })
        assert mc_resp is not None
        self.assertFalse(mc_resp["result"]["isError"])
        mc_data = json.loads(mc_resp["result"]["content"][0]["text"])
        self.assertEqual(mc_data["stats"]["flaky_branches_eliminated"], 3)
        self.assertEqual(len(mc_data["consensus_divergences"]), 1)

        ms_resp = srv.handle_message({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {"name": "inspect_symbols", "arguments": {"symbol_paths": [str(EXAMPLES / "drcov_parser" / "parser.symbols.json")]}},
        })
        assert ms_resp is not None
        self.assertEqual(json.loads(ms_resp["result"]["content"][0]["text"])["symbol_count"], 5)

        mcap_resp = srv.handle_message({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {"name": "capture_traces", "arguments": {"list_backends": True}},
        })
        assert mcap_resp is not None
        self.assertTrue(json.loads(mcap_resp["result"]["content"][0]["text"])["python"]["available"])


if __name__ == "__main__":
    unittest.main()
