"""Cross-tool ecosystem interoperability tests (StructLens, PatchBox, ChronoLift)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ImportError:  # Python 3.10
    tomllib = None  # type: ignore[assignment]

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from whybranch.ecosystem import export_handoff
from whybranch.engine.differ import diff_traces
from whybranch.mcp_server import WhyBranchMCPServer
from whybranch.models import DiffOptions
from whybranch.parsers import load_trace
from whybranch.symbols import load_symbols

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


class TestEcosystemInterop(unittest.TestCase):
    def test_structlens_object_graph_and_hpp_symbol_enrichment(self) -> None:
        # Authentic StructLens ObjectGraph.to_dict() payload
        sl_graph = {
            "root_addr": "0x20841000",
            "structs": [
                {
                    "name": "Game_Inventory",
                    "base_addr": "0x20842000",
                    "total_size": 64,
                    "vtables": [],
                    "fields": [
                        {"offset": "0x10", "offset_int": 16, "size": 4, "name": "slot_count", "type": "uint32_t"},
                    ],
                },
                {
                    "name": "Game_Player",
                    "base_addr": "0x20841000",
                    "total_size": 160,
                    "vtables": [
                        {
                            "vtable_addr": "0x14005000",
                            "module_offset": "game.exe+0x5000",
                            "methods": [
                                {"index": 0, "name": "CanUseItem", "address": "0x14002930", "module_offset": "game.exe+0x2930"},
                            ],
                        }
                    ],
                    "fields": [
                        {"offset": "0x40", "offset_int": 64, "size": 1, "name": "is_owned", "type": "uint8_t"},
                        {
                            "offset": "0x44",
                            "offset_int": 68,
                            "size": 1,
                            "name": "ready_flags",
                            "type": "uint8_t",
                            "observed_bitmasks": ["0x1"],
                        },
                    ],
                },
            ],
            "edges": [{"from": "0x20841000", "offset": "0x28", "to": "0x20842000"}],
        }

        sl_hpp = """
        struct Game_Player {
            void* vtable;               // 0x0000 | 6 methods
            uint8_t pad_0x0008[0x3c];   // 0x0008
            uint8_t ready_flag_hpp;     // 0x0044 | R:48 via cmp
        };
        """

        with tempfile.TemporaryDirectory(prefix="wb_sl_") as td:
            g_path = Path(td) / "graph.json"
            g_path.write_text(json.dumps(sl_graph), encoding="utf-8")
            h_path = Path(td) / "player.hpp"
            h_path.write_text(sl_hpp, encoding="utf-8")

            # Verify VTable method symbol + StructLens field enrichment on flagship x86 demo
            tbl = load_symbols([g_path])
            self.assertEqual(tbl.lookup(address=0, offset=0x2930, module="game.exe"), "Game_Player::CanUseItem")

            ta = load_trace(EXAMPLES / "x86_item_check" / "run_a_fail.jsonl")
            tb = load_trace(EXAMPLES / "x86_item_check" / "run_b_ok.jsonl")
            res = diff_traces(ta, tb, DiffOptions(symbol_paths=[str(g_path)]))
            self.assertIn("Game_Player.ready_flags", res.divergences[0].one_liner)
            self.assertIn("masks=0x1", res.divergences[0].one_liner)

            # Verify C++20 StructLens .hpp header enrichment too!
            ta2 = load_trace(EXAMPLES / "x86_item_check" / "run_a_fail.jsonl")
            tb2 = load_trace(EXAMPLES / "x86_item_check" / "run_b_ok.jsonl")
            res2 = diff_traces(ta2, tb2, DiffOptions(symbol_paths=[str(h_path)]))
            self.assertIn("Game_Player.ready_flag_hpp", res2.divergences[0].one_liner)

    def test_structlens_capture_v1_trace_diff(self) -> None:
        def make_bundle(val_hex: str, branch_ip: str, branch_mod_off: str) -> bytes:
            return json.dumps({
                "format": "structlens-capture-v1",
                "pid": 1234,
                "arch": "x86_64",
                "root_addr": "0x20841000",
                "root_size": 160,
                "modules": [{"name": "game.exe", "base": "0x14000000", "size": 0x100000}],
                "segments": [],
                "symbols": {"0x14002a10": "can_use_item+0x20"},
                "events": [
                    {
                        "timestamp_ns": 1, "thread_id": 1, "ip": "0x1400293d",
                        "module_offset": "game.exe+0x293d", "base_addr": "0x20841000",
                        "effective_addr": "0x20841040", "offset": 0x40, "size": 1,
                        "kind": "read", "mnemonic": "movzx", "op_str": "eax, byte ptr [rcx+0x40]",
                        "raw_value": "01",
                    },
                    {
                        "timestamp_ns": 2, "thread_id": 1, "ip": "0x14002a10",
                        "module_offset": "game.exe+0x2a10", "base_addr": "0x20841000",
                        "effective_addr": "0x20841044", "offset": 0x44, "size": 1,
                        "kind": "read", "mnemonic": "cmp", "op_str": "byte ptr [rcx+0x44], 1",
                        "raw_value": val_hex, "compare_imm": 1,
                    },
                    {
                        "timestamp_ns": 3, "thread_id": 1, "ip": branch_ip,
                        "module_offset": branch_mod_off, "base_addr": "0x20841000",
                        "effective_addr": "0x20841048", "offset": 0x48, "size": 4,
                        "kind": "write", "mnemonic": "mov", "op_str": "dword ptr [rcx+0x48], eax",
                        "raw_value": "00000000",
                    },
                ],
            }).encode("utf-8")

        ta = load_trace(make_bundle("00", "0x14002a48", "game.exe+0x2a48"), name="fail.structlens.json")
        tb = load_trace(make_bundle("01", "0x14002a16", "game.exe+0x2a16"), name="ok.structlens.json")
        self.assertEqual(ta.format, "structlens-capture")
        res = diff_traces(ta, tb)
        self.assertEqual(len(res.divergences), 1)
        self.assertIn("[obj+0x44]", res.divergences[0].one_liner)
        self.assertIn("0x0", res.divergences[0].one_liner)
        self.assertIn("0x1", res.divergences[0].one_liner)

    def test_patchbox_trace_parser_and_toml_handoff(self) -> None:
        # Authentic PatchBox `patchbox_trace_fault` output JSON
        pb_base = json.dumps({
            "run_id": "run_baseline",
            "arch": "x86_64",
            "succeeded": True,
            "trace": [
                {"step": 0, "address": "0x14001000", "insn": "cmp edx, 100", "sp": "0x7ff000", "ret_reg": "0xe1"},
                {"step": 1, "address": "0x14001003", "insn": "jle 0x14001010", "sp": "0x7ff000", "ret_reg": "0xe1"},
                {"step": 2, "address": "0x14001005", "insn": "mov eax, edx", "sp": "0x7ff000", "ret_reg": "0xe1"},
            ],
        }).encode("utf-8")
        pb_hook = json.dumps({
            "run_id": "run_hook",
            "arch": "x86_64",
            "succeeded": True,
            "trace": [
                {"step": 0, "address": "0x14001000", "insn": "cmp edx, 100", "sp": "0x7ff000", "ret_reg": "0x64"},
                {"step": 1, "address": "0x14001003", "insn": "jle 0x14001010", "sp": "0x7ff000", "ret_reg": "0x64"},
                {"step": 2, "address": "0x14001010", "insn": "mov eax, 100", "sp": "0x7ff000", "ret_reg": "0x64"},
            ],
        }).encode("utf-8")

        ta = load_trace(pb_base, name="baseline.json")
        tb = load_trace(pb_hook, name="hook.json")
        self.assertEqual(ta.format, "patchbox")
        res = diff_traces(ta, tb)
        self.assertEqual(len(res.divergences), 1)
        self.assertIn("jle 0x14001010", res.divergences[0].one_liner)

        # Export PatchBox TOML handoff and validate TOML syntax using stdlib tomllib!
        ta_x = load_trace(EXAMPLES / "x86_item_check" / "run_a_fail.jsonl")
        tb_x = load_trace(EXAMPLES / "x86_item_check" / "run_b_ok.jsonl")
        res_x = diff_traces(ta_x, tb_x)

        pb_ho = export_handoff(
            res_x,
            "patchbox",
            snapshot_path="snapshots/item.pbsnap",
            structlens_json_path="graph.json",
        )
        if tomllib is not None:
            parsed_toml = tomllib.loads(pb_ho["patchbox_toml"])
            self.assertEqual(parsed_toml["snapshot"]["path"], "snapshots/item.pbsnap")
            self.assertEqual(parsed_toml["snapshot"]["entry"], "game.exe!can_use_item")
            self.assertEqual(parsed_toml["structs"]["structlens_json"], "graph.json")
            self.assertTrue(parsed_toml["hook"][0]["assert"]["abi_clean"])
        else:
            self.assertIn('path = "snapshots/item.pbsnap"', pb_ho["patchbox_toml"])
            self.assertIn('entry = "game.exe!can_use_item"', pb_ho["patchbox_toml"])
            self.assertIn('structlens_json = "graph.json"', pb_ho["patchbox_toml"])
            self.assertIn("abi_clean = true", pb_ho["patchbox_toml"])

        # Export StructLens & ChronoLift handoffs too
        sl_ho = export_handoff(res_x, "structlens")
        self.assertEqual(sl_ho["discovered_fields"][0]["offset"], "0x44")
        self.assertEqual(sl_ho["mcp_calls"][0]["tool"], "inspect_object")

        cl_ho = export_handoff(res_x, "chronolift")
        self.assertEqual(cl_ho["target_tool"], "chronolift")
        self.assertEqual(cl_ho["fork_rip"], "0x14002a14")
        self.assertGreater(len(cl_ho["path_a_events"]), 0)

    def test_chronolift_trace_event_parser(self) -> None:
        cl_a = "\n".join([
            json.dumps({"step": 0, "tick": 0, "rip": 0x401000, "disasm": "mov eax, dword ptr [rdi+0x8]", "mem_read": [0x600008, 4, 0], "reg_write": ["rax", 9, 0]}),
            json.dumps({"step": 1, "tick": 1, "rip": 0x401004, "disasm": "cmp eax, 1", "mem_read": None}),
            json.dumps({"step": 2, "tick": 2, "rip": 0x401007, "disasm": "jne 0x401020", "branch_taken": True}),
            json.dumps({"step": 3, "tick": 3, "rip": 0x401020, "disasm": "mov eax, 0", "mem_write": [0x600010, 4, 0, 0xFF]}),
        ]).encode("utf-8")
        cl_b = "\n".join([
            json.dumps({"step": 0, "tick": 0, "rip": 0x401000, "disasm": "mov eax, dword ptr [rdi+0x8]", "mem_read": [0x600008, 4, 1], "reg_write": ["rax", 9, 1]}),
            json.dumps({"step": 1, "tick": 1, "rip": 0x401004, "disasm": "cmp eax, 1", "mem_read": None}),
            json.dumps({"step": 2, "tick": 2, "rip": 0x401007, "disasm": "jne 0x401020", "branch_taken": False}),
            json.dumps({"step": 3, "tick": 3, "rip": 0x401009, "disasm": "mov eax, 1", "mem_write": [0x600010, 4, 0, 1]}),
        ]).encode("utf-8")

        ta = load_trace(cl_a, name="cl_a.jsonl")
        tb = load_trace(cl_b, name="cl_b.jsonl")
        self.assertEqual(ta.format, "chronolift")
        res = diff_traces(ta, tb)
        self.assertEqual(len(res.divergences), 1)
        self.assertIn("cmp eax, 1", res.divergences[0].one_liner)
        self.assertIn("0x0 (0)", res.divergences[0].one_liner)
        self.assertIn("0x1 (1)", res.divergences[0].one_liner)

    def test_handoff_cli_and_mcp_tool(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")
        fa = str(EXAMPLES / "x86_item_check" / "run_a_fail.jsonl")
        fb = str(EXAMPLES / "x86_item_check" / "run_b_ok.jsonl")

        p = subprocess.run(
            [sys.executable, "-m", "whybranch", "handoff", "patchbox", fa, fb, "--toml-only"],
            cwd=str(ROOT), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        if tomllib is not None:
            parsed = tomllib.loads(p.stdout)
            self.assertEqual(parsed["snapshot"]["entry"], "game.exe!can_use_item")
        else:
            self.assertIn('entry = "game.exe!can_use_item"', p.stdout)

        srv = WhyBranchMCPServer()
        resp = srv.handle_message({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "export_ecosystem_handoff",
                "arguments": {"target_tool": "structlens", "trace_a": fa, "trace_b": fb},
            },
        })
        assert resp is not None
        self.assertFalse(resp["result"]["isError"])
        data = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(data["target_tool"], "structlens")
        self.assertEqual(data["discovered_fields"][0]["offset"], "0x44")

        pr = srv.handle_message({
            "jsonrpc": "2.0",
            "id": 202,
            "method": "prompts/get",
            "params": {"name": "re_suite_workflow", "arguments": {"trace_a": fa, "trace_b": fb}},
        })
        assert pr is not None
        self.assertIn("StructLens", pr["result"]["messages"][0]["content"]["text"])
        self.assertIn("PatchBox", pr["result"]["messages"][0]["content"]["text"])


if __name__ == "__main__":
    unittest.main()
