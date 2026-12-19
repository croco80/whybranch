"""GDB, LLDB, and WinDbg text execution trace log parser.

Handles standard debugger instruction trace outputs:
  GDB:    => 0x0000555555555210 <check_item+32>: cmp byte ptr [rcx+0x44],0x1
  LLDB:   -> 0x100003f20 <+32>: cmp w8, #0x1
  WinDbg: 00007ff6`41202a10 80794401 cmp byte ptr [rcx+44h],1 ds:002b:00000000`20841044=00
  Plus interleaved register lines (`rax=00000001 rbx=...` or `rax 0x1 1`).
"""

from __future__ import annotations

import re
from pathlib import Path

from whybranch.disasm import ALL_REG_NAMES, infer_arch_from_regs, split_disasm
from whybranch.models import MemoryAccess, Trace, TraceEvent

# GDB / LLDB instruction line
_GDB_INSN_RE = re.compile(
    r"^(?:=>|->)?\s*0x(?P<addr>[0-9a-fA-F]+)\s*(?:<(?P<sym>[^>]+)>)?\s*:\s*(?P<disasm>.+)$"
)

# WinDbg instruction line: `00007ff6`41202a10 80794401 cmp byte ptr [rcx+44h],1`
_WINDBG_INSN_RE = re.compile(
    r"^(?P<addr>[0-9a-fA-F]{8}`[0-9a-fA-F]{8}|[0-9a-fA-F]{8,16})\s+(?P<bytes>[0-9a-fA-F]{2,30})\s+(?P<disasm>.+)$"
)

# WinDbg trailing effective address memory annotation: `ds:002b:00000000`20841044=00`
_WINDBG_MEM_RE = re.compile(
    r"\b(?:ds|es|ss|cs|fs|gs):[0-9a-fA-F]{4}:(?P<addr>[0-9a-fA-F`]+)=(?P<val>[0-9a-fA-F]+)\b"
)

# Register key=val pairs: `rax=0000000000000001` or `rcx=0x20841000`
_REG_EQ_RE = re.compile(r"\b([a-zA-Z][a-zA-Z0-9]{1,5})\s*=\s*(?:0x)?([0-9a-fA-F`]+)\b")

# GDB `info registers` style: `rax            0x1                 1`
_GDB_INFO_REG_RE = re.compile(r"^\s*([a-zA-Z][a-zA-Z0-9]{1,5})\s+0x([0-9a-fA-F]+)\b")

# Module!Symbol header in WinDbg: `game!can_use_item+0x20:`
_WINDBG_SYM_RE = re.compile(r"^(?P<mod>[A-Za-z0-9_.-]+)!(?P<sym>[^\s:]+):?\s*$")

# Linux `perf script` Intel PT branch line:
#   app 1234 [000] 12.345: 1 branches: 5555555551ac check_feature+0xc (/bin/app) => 5555555551d0 feature_denied+0x0 (/bin/app)
_PERF_BRANCH_RE = re.compile(
    r"(?:branches|instructions)\S*:\s*(?:0x)?(?P<src_addr>[0-9a-fA-F]+)\s+(?P<src_sym>\S+)\s+\((?P<src_dso>[^)]+)\)"
    r"(?:\s*=>\s*(?:0x)?(?P<dst_addr>[0-9a-fA-F]+)\s+(?P<dst_sym>\S+)\s+\((?P<dst_dso>[^)]+)\))?"
)


def _clean_hex(s: str) -> int:
    return int(s.replace("`", ""), 16)


def parse_debugger_log(text: str, name: str, path: str = "") -> Trace:
    """Parse GDB, LLDB, WinDbg, or Linux `perf script` Intel PT trace logs."""
    events: list[TraceEvent] = []
    running_regs: dict[str, int] = {}
    cur_mod = ""
    cur_sym = ""
    arch = "unknown"
    fmt = "debugger-log"

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        # Linux `perf script` Intel PT branch/instruction line
        mp = _PERF_BRANCH_RE.search(line)
        if mp:
            fmt = "perf-pt"
            src_addr = int(mp.group("src_addr"), 16)
            src_sym = mp.group("src_sym")
            src_mod = mp.group("src_dso").replace("\\", "/").rsplit("/", 1)[-1]
            dst_addr_s = mp.group("dst_addr")
            dst_sym = mp.group("dst_sym") or ""
            if dst_addr_s:
                dst_addr = int(dst_addr_s, 16)
                dst_mod = (mp.group("dst_dso") or "").replace("\\", "/").rsplit("/", 1)[-1]
                events.append(
                    TraceEvent(
                        seq=len(events),
                        address=src_addr,
                        module=src_mod,
                        symbol="" if src_sym == "[unknown]" else src_sym,
                        mnemonic="jcc",
                        operands=f"0x{dst_addr:x}",
                        disasm=f"branch {src_sym} -> {dst_sym or hex(dst_addr)}",
                        event_kind="bb",
                    )
                )
                events.append(
                    TraceEvent(
                        seq=len(events),
                        address=dst_addr,
                        module=dst_mod,
                        symbol="" if dst_sym == "[unknown]" else dst_sym,
                        mnemonic="target",
                        disasm=f"target {dst_sym or hex(dst_addr)}",
                        event_kind="bb",
                    )
                )
            else:
                events.append(
                    TraceEvent(
                        seq=len(events),
                        address=src_addr,
                        module=src_mod,
                        symbol="" if src_sym == "[unknown]" else src_sym,
                        mnemonic="insn",
                        disasm=src_sym,
                    )
                )
            continue

        # WinDbg symbol header line (`game!can_use_item+0x20:`)
        ms = _WINDBG_SYM_RE.match(line)
        if ms:
            cur_mod = ms.group("mod")
            cur_sym = ms.group("sym")
            fmt = "windbg"
            continue

        # GDB / LLDB instruction line
        mg = _GDB_INSN_RE.match(line)
        if mg:
            if line.startswith("->"):
                fmt = "lldb"
            elif fmt == "debugger-log":
                fmt = "gdb"
            addr = int(mg.group("addr"), 16)
            sym = (mg.group("sym") or "").strip()
            disasm = " ".join(mg.group("disasm").strip().split())
            mnemonic, operands = split_disasm(disasm)
            events.append(
                TraceEvent(
                    seq=len(events),
                    address=addr,
                    module=cur_mod,
                    symbol=sym or cur_sym,
                    mnemonic=mnemonic,
                    operands=operands,
                    disasm=disasm,
                    regs=dict(running_regs),
                )
            )
            continue

        # WinDbg instruction line
        mw = _WINDBG_INSN_RE.match(line)
        if mw:
            fmt = "windbg"
            addr = _clean_hex(mw.group("addr"))
            raw_bytes = mw.group("bytes").lower()
            disasm_raw = mw.group("disasm").strip()
            mem_reads: list[MemoryAccess] = []

            mm = _WINDBG_MEM_RE.search(disasm_raw)
            if mm:
                mem_addr = _clean_hex(mm.group("addr"))
                mem_val = mm.group("val").lower()
                mem_reads.append(
                    MemoryAccess(
                        address=mem_addr,
                        value=f"0x{mem_val}",
                        size=max(1, len(mem_val) // 2),
                        access="read",
                    )
                )
                disasm_raw = disasm_raw[: mm.start()].strip()

            mnemonic, operands = split_disasm(disasm_raw)
            events.append(
                TraceEvent(
                    seq=len(events),
                    address=addr,
                    module=cur_mod,
                    symbol=cur_sym,
                    mnemonic=mnemonic,
                    operands=operands,
                    disasm=disasm_raw,
                    raw_bytes=raw_bytes,
                    regs=dict(running_regs),
                    mem_reads=mem_reads,
                )
            )
            continue

        # GDB `info registers` line
        mr_gdb = _GDB_INFO_REG_RE.match(line)
        if mr_gdb:
            rk = mr_gdb.group(1).lower()
            if rk in ALL_REG_NAMES:
                rv = int(mr_gdb.group(2), 16)
                running_regs[rk] = rv
                if events:
                    events[-1].regs[rk] = rv
                if arch == "unknown":
                    arch = infer_arch_from_regs(running_regs)
                continue

        # Generic `reg=val` register dump line (WinDbg / custom GDB hook)
        reg_matches = list(_REG_EQ_RE.finditer(line))
        if reg_matches:
            valid = 0
            for rm in reg_matches:
                rk = rm.group(1).lower()
                if rk in ALL_REG_NAMES:
                    rv = _clean_hex(rm.group(2))
                    running_regs[rk] = rv
                    if events:
                        events[-1].regs[rk] = rv
                    valid += 1
            if valid > 0 and arch == "unknown":
                arch = infer_arch_from_regs(running_regs)

    if arch == "unknown":
        arch = "x86_64"

    return Trace(
        name=name or Path(path).name or "debugger_trace",
        path=path,
        format=fmt,
        arch=arch,
        events=events,
    )
