"""Tests for all WhyBranch trace parsers (JSONL, Tenet, x64dbg bin/text, drcov bin/text, GDB/LLDB/WinDbg, gzip)."""

from __future__ import annotations

import gzip
import json
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from whybranch.parsers import load_trace

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _build_synthetic_x64dbg_trace64() -> bytes:
    """Build a minimal valid x64dbg binary TRAC (.trace64) file with 2 instructions."""
    header = json.dumps({"ver": 1, "arch": "x64", "compression": ""}).encode("utf-8")
    out = bytearray(b"TRAC")
    out.extend(struct.pack("<I", len(header)))
    out.extend(header)

    # Instruction 1: rip (reg index 16) = 0x14002a10, rax (index 0) = 0x5, 1 mem read
    op1 = bytes.fromhex("80794401")  # cmp byte ptr [rcx+0x44], 1
    out.append(0x00)  # block_type
    out.append(2)     # 2 reg changes: rax(idx 0), rip(delta 15 -> pos 16)
    out.append(1)     # 1 mem access
    out.append(0x80 | len(op1))  # has_tid | opcode_len
    out.extend(struct.pack("<I", 4242))  # tid
    out.extend(op1)
    out.extend(bytes([0, 15]))  # cumulative reg indices: 0 -> rax, +1+15=16 -> rip
    out.extend(struct.pack("<QQ", 0x5, 0x14002A10))
    out.extend(bytes([0x01]))  # mem flag bit0=1 (read / unchanged)
    out.extend(struct.pack("<Q", 0x20841044))  # mem addr
    out.extend(struct.pack("<Q", 0x0))         # old data

    # Instruction 2: rip = 0x14002a14, 0 mem accesses
    op2 = bytes.fromhex("7532")  # jne +0x32
    out.append(0x00)
    out.append(1)  # 1 reg change: rip (index 16)
    out.append(0)
    out.append(len(op2))  # no tid
    out.extend(op2)
    out.extend(bytes([16]))
    out.extend(struct.pack("<Q", 0x14002A14))
    return bytes(out)


def _build_synthetic_binary_drcov() -> bytes:
    header = (
        "DRCOV VERSION: 2\n"
        "DRCOV FLAVOR: drcov\n"
        "Module Table: version 2, count 1\n"
        "Columns: id, base, end, entry, checksum, timestamp, path\n"
        " 0, 0x00007ff610000000, 0x00007ff610100000, 0x00007ff610001000, 0x0, 0x0, /bin/demo\n"
        "BB Table: 3 bbs\n"
    ).encode("utf-8")
    bbs = (
        struct.pack("<IHH", 0x1000, 20, 0)
        + struct.pack("<IHH", 0x1014, 16, 0)
        + struct.pack("<IHH", 0x1040, 12, 0)
    )
    return header + bbs


class TestParsers(unittest.TestCase):
    def test_jsonl_x86_demo_and_gzip(self) -> None:
        p = EXAMPLES / "x86_item_check" / "run_a_fail.jsonl"
        tr = load_trace(p)
        self.assertEqual(tr.format, "jsonl")
        self.assertEqual(tr.arch, "x86_64")
        self.assertGreater(len(tr.events), 25)
        cmp_ev = [e for e in tr.events if e.address == 0x14002A10][0]
        self.assertEqual(cmp_ev.mnemonic, "cmp")
        self.assertEqual(len(cmp_ev.mem_reads), 1)
        self.assertEqual(cmp_ev.mem_reads[0].value, "0x00")

        # Gzipped bytes transparent load
        gz_bytes = gzip.compress(p.read_bytes())
        tr_gz = load_trace(gz_bytes, name="run_a.jsonl.gz")
        self.assertEqual(len(tr_gz.events), len(tr.events))

    def test_tenet_delta_reconstruction(self) -> None:
        p = EXAMPLES / "tenet_protocol_check" / "run_a_reject.trace"
        tr = load_trace(p)
        self.assertEqual(tr.format, "tenet")
        self.assertEqual(len(tr.modules), 1)
        self.assertEqual(tr.modules[0].name, "netcore.dll")
        # Step 6 (test cl, 0x04) should still carry rbx from step 1 via delta reconstruction!
        test_ev = [e for e in tr.events if "test cl" in e.disasm][0]
        self.assertEqual(test_ev.regs["rbx"], 0x7F100000)
        self.assertEqual(test_ev.regs["rcx"], 0x0)
        # Step 5 had mr=0x7f10000c:00
        read_ev = [e for e in tr.events if e.mem_reads and e.mem_reads[0].address == 0x7F10000C][0]
        self.assertEqual(read_ev.mem_reads[0].value, "0x0")

    def test_x64dbg_binary_and_text(self) -> None:
        raw = _build_synthetic_x64dbg_trace64()
        tr = load_trace(raw, name="sample.trace64")
        self.assertEqual(tr.format, "x64dbg-bin")
        self.assertEqual(tr.arch, "x86_64")
        self.assertEqual(len(tr.events), 2)
        self.assertEqual(tr.events[0].address, 0x14002A10)
        self.assertEqual(tr.events[0].thread_id, 4242)
        self.assertEqual(tr.events[0].regs["rax"], 5)
        self.assertEqual(tr.events[0].mem_reads[0].address, 0x20841044)
        self.assertEqual(tr.events[1].address, 0x14002A14)

        text_log = (
            "00007FF641202A10 | cmp byte ptr [rcx+0x44], 1 | rcx=0000000020841000 rax=0\n"
            "00007FF641202A14 | jne 0x7FF641202A48 | rflags=297\n"
        )
        tr_txt = load_trace(text_log.encode("utf-8"), name="x64.log")
        self.assertEqual(tr_txt.format, "x64dbg-text")
        self.assertEqual(len(tr_txt.events), 2)
        self.assertEqual(tr_txt.events[0].mnemonic, "cmp")
        self.assertEqual(tr_txt.events[1].regs["rcx"], 0x20841000)

    def test_drcov_text_and_binary(self) -> None:
        tr_txt = load_trace(EXAMPLES / "drcov_parser" / "run_a_error.drcov")
        self.assertEqual(tr_txt.format, "drcov")
        self.assertEqual(len(tr_txt.events), 8)
        self.assertEqual(tr_txt.events[0].module, "parser.exe")
        self.assertEqual(tr_txt.events[0].offset, 0x1000)

        tr_bin = load_trace(_build_synthetic_binary_drcov(), name="bin.drcov")
        self.assertEqual(tr_bin.format, "drcov")
        self.assertEqual(len(tr_bin.events), 3)
        self.assertEqual(tr_bin.events[2].offset, 0x1040)

    def test_gdb_and_windbg_logs(self) -> None:
        tr_gdb = load_trace(EXAMPLES / "gdb_feature_gate" / "run_a_denied.log")
        self.assertEqual(tr_gdb.format, "gdb")
        self.assertEqual(len(tr_gdb.events), 9)
        je_ev = [e for e in tr_gdb.events if e.mnemonic == "je"][0]
        self.assertEqual(je_ev.regs["rax"], 0)
        self.assertEqual(je_ev.regs["rflags"], 0x246)

        windbg_log = (
            "game!can_use_item+0x20:\n"
            "00007ff6`41202a10 80794401 cmp byte ptr [rcx+44h],1 ds:002b:00000000`20841044=00\n"
            "rax=0000000000000000 rcx=0000000020841000\n"
            "00007ff6`41202a14 7532 jne 00007ff6`41202a48\n"
        )
        tr_wd = load_trace(windbg_log.encode("utf-8"), name="wd.log")
        self.assertEqual(tr_wd.format, "windbg")
        self.assertEqual(tr_wd.events[0].module, "game")
        self.assertEqual(tr_wd.events[0].mem_reads[0].address, 0x20841044)
        self.assertEqual(tr_wd.events[0].mem_reads[0].value, "0x00")


if __name__ == "__main__":
    unittest.main()
