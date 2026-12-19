"""Tenet (.trace) delta-encoded execution trace parser.

Supports gaasedelen/tenet's comma-separated register and memory delta format:
    rip=0x14002a10,rax=0x0,rcx=0x20841000,mr=0x20841044:00
    rip=0x14002a14,rflags=0x246
    # Optional metadata comments:
    # module: game.exe base=0x14000000 size=0x500000
    # disasm annotations after `;` or `disasm=` key are also preserved.
"""

from __future__ import annotations

import re
from pathlib import Path

from whybranch.disasm import infer_arch_from_regs, split_disasm
from whybranch.models import MemoryAccess, ModuleInfo, Trace, TraceEvent

_PC_REGS = ("rip", "eip", "pc")
_MOD_COMMENT_RE = re.compile(
    r"module\s*:\s*(\S+)\s+base\s*=\s*(?:0x)?([0-9a-fA-F]+)(?:\s+size\s*=\s*(?:0x)?([0-9a-fA-F]+))?",
    re.IGNORECASE,
)


def _hex_int(s: str) -> int:
    s = s.strip()
    if s.lower().startswith("0x"):
        return int(s, 16)
    return int(s, 16)


def parse_tenet_trace(text: str, name: str, path: str = "") -> Trace:
    """Parse a Tenet delta-encoded trace file into a full-state Trace."""
    events: list[TraceEvent] = []
    modules: list[ModuleInfo] = []
    running_regs: dict[str, int] = {}
    arch = "unknown"

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        # Parse optional comment metadata headers (e.g. module base maps)
        if line.startswith("#"):
            m = _MOD_COMMENT_RE.search(line)
            if m:
                mod_name = m.group(1)
                mod_base = int(m.group(2), 16)
                mod_size = int(m.group(3), 16) if m.group(3) else 0
                modules.append(ModuleInfo(name=mod_name, base=mod_base, size=mod_size))
            continue

        # Optional inline disassembly comment after `;` or `//`
        inline_disasm = ""
        inline_sym = ""
        if ";" in line:
            line, comment = line.split(";", 1)
            comment = comment.strip()
            if "|" in comment:
                left, right = comment.split("|", 1)
                inline_sym = left.strip()
                inline_disasm = right.strip()
            else:
                inline_disasm = comment

        mem_reads: list[MemoryAccess] = []
        mem_writes: list[MemoryAccess] = []
        step_pc: int | None = None
        disasm = inline_disasm
        sym = inline_sym
        mod = ""
        tid = 0

        for part in line.split(","):
            part = part.strip()
            if not part or "=" not in part:
                continue
            key, val = part.split("=", 1)
            key_l = key.strip().lower()
            val = val.strip()

            if key_l in ("mr", "mw"):
                # Format: mr=0x20841044:00 or mr=20841044:01000000
                if ":" in val:
                    addr_s, hex_bytes = val.split(":", 1)
                    addr = _hex_int(addr_s)
                    clean_bytes = hex_bytes.strip().lower()
                    size = max(1, len(clean_bytes) // 2) if clean_bytes else 0
                    # Display scalar little-endian value when 1, 2, 4, or 8 bytes
                    formatted = f"0x{clean_bytes}" if not clean_bytes.startswith("0x") else clean_bytes
                    if size in (1, 2, 4, 8) and len(clean_bytes) == size * 2:
                        try:
                            le_val = int.from_bytes(bytes.fromhex(clean_bytes), "little")
                            formatted = f"0x{le_val:x}"
                        except ValueError:
                            pass
                    ma = MemoryAccess(
                        address=addr,
                        value=formatted,
                        size=size,
                        access="read" if key_l == "mr" else "write",
                    )
                    if key_l == "mr":
                        mem_reads.append(ma)
                    else:
                        mem_writes.append(ma)
            elif key_l == "disasm":
                disasm = val
            elif key_l in ("sym", "symbol"):
                sym = val
            elif key_l in ("mod", "module"):
                mod = val
            elif key_l == "tid":
                try:
                    tid = int(val, 0)
                except ValueError:
                    pass
            else:
                try:
                    ival = _hex_int(val)
                    running_regs[key_l] = ival
                    if key_l in _PC_REGS:
                        step_pc = ival
                except ValueError:
                    pass

        if step_pc is None:
            for pc_k in _PC_REGS:
                if pc_k in running_regs:
                    step_pc = running_regs[pc_k]
                    break
        if step_pc is None:
            continue

        if arch == "unknown":
            arch = infer_arch_from_regs(running_regs)

        mnemonic, operands = split_disasm(disasm) if disasm else ("", "")

        events.append(
            TraceEvent(
                seq=len(events),
                address=step_pc,
                module=mod,
                symbol=sym,
                mnemonic=mnemonic,
                operands=operands,
                disasm=disasm,
                regs=dict(running_regs),
                mem_reads=mem_reads,
                mem_writes=mem_writes,
                thread_id=tid,
            )
        )

    if arch == "unknown":
        arch = "x86_64"

    return Trace(
        name=name or Path(path).name or "tenet_trace",
        path=path,
        format="tenet",
        arch=arch,
        modules=modules,
        events=events,
    )
