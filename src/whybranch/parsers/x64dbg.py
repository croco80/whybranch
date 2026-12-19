"""x64dbg trace parser: binary (.trace64 / .trace32) and text trace logs.

Binary x64dbg trace format specification:
  - 4 bytes magic: b"TRAC"
  - 4 bytes little-endian uint32: JSON header byte length
  - N bytes UTF-8 JSON header: {"ver": 1, "arch": "x64"|"x86", "compression": "", ...}
  - Sequence of trace blocks:
      - 1 byte block_type (0x00 = instruction record)
      - 1 byte register_changes (count)
      - 1 byte memory_accesses (count)
      - 1 byte flags_and_opcode_size:
          bit 7 (0x80): thread_id present (uint32 follows)
          bits 0..3 (0x0F): opcode byte count (0..15)
      - [optional 4 bytes uint32 thread_id]
      - opcode_size bytes: raw instruction bytes
      - register_changes bytes: uint8 register indices
      - register_changes * pointer_size bytes: uint64/uint32 new register values
      - memory_accesses bytes: uint8 flags (bit 0 = write/changed)
      - memory_accesses * pointer_size bytes: addresses
      - memory_accesses * pointer_size bytes: old data
      - [for each memory access without bit 0 == 0? Note: when bit0==0 -> new data present]
"""

from __future__ import annotations

import json
import re
import struct
from pathlib import Path

from whybranch.disasm import split_disasm, try_disassemble_bytes
from whybranch.models import MemoryAccess, Trace, TraceEvent

# x64dbg REGDUMP register order for x64 (subset of general-purpose + flags + cip)
X64DBG_REGS_64 = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "rip", "rflags", "gs", "fs", "es", "ds", "cs", "ss",
]

X64DBG_REGS_32 = [
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
    "eip", "eflags", "gs", "fs", "es", "ds", "cs", "ss",
]

_TEXT_PIPE_RE = re.compile(
    r"^(?:(?P<tid>\d+)\s*\|\s*)?(?:0x)?(?P<addr>[0-9a-fA-F]{6,16})\s*\|\s*(?P<disasm>[^|]+?)(?:\s*\|\s*(?P<rest>.*))?$"
)
_REG_KV_RE = re.compile(r"\b([a-zA-Z][a-zA-Z0-9]{1,5})\s*[:=]\s*(?:0x)?([0-9a-fA-F]+)\b")


def is_x64dbg_binary(data: bytes) -> bool:
    return len(data) >= 8 and data[:4] == b"TRAC"


def parse_x64dbg_binary(data: bytes, name: str, path: str = "") -> Trace:
    """Parse binary x64dbg .trace64 / .trace32 file."""
    if not is_x64dbg_binary(data):
        raise ValueError("Not a valid x64dbg binary trace (missing TRAC magic)")

    header_len = struct.unpack_from("<I", data, 4)[0]
    pos = 8
    header_json = data[pos : pos + header_len].decode("utf-8", errors="replace")
    pos += header_len
    header = json.loads(header_json) if header_json.strip() else {}

    arch_raw = str(header.get("arch", "x64")).lower()
    is_64 = arch_raw in ("x64", "x86_64", "amd64")
    arch = "x86_64" if is_64 else "x86"
    ptr_size = 8 if is_64 else 4
    ptr_fmt = "<Q" if is_64 else "<I"
    reg_names = X64DBG_REGS_64 if is_64 else X64DBG_REGS_32
    pc_reg = "rip" if is_64 else "eip"

    running_regs: dict[str, int] = {}
    events: list[TraceEvent] = []
    cur_tid = 0
    total = len(data)

    while pos + 4 <= total:
        block_type = data[pos]
        pos += 1
        if block_type != 0x00:
            break

        reg_changes = data[pos]
        mem_accesses = data[pos + 1]
        flags_and_len = data[pos + 2]
        pos += 3

        has_tid = bool(flags_and_len & 0x80)
        opcode_size = flags_and_len & 0x0F

        if has_tid:
            if pos + 4 > total:
                break
            cur_tid = struct.unpack_from("<I", data, pos)[0]
            pos += 4

        if pos + opcode_size > total:
            break
        opcodes = data[pos : pos + opcode_size]
        pos += opcode_size

        if pos + reg_changes + reg_changes * ptr_size > total:
            break
        reg_indices = list(data[pos : pos + reg_changes])
        pos += reg_changes

        # x64dbg encodes register positions cumulatively (delta-indexed) or direct
        # Standard x64dbg TraceRecord encodes cumulative register position offsets
        reg_pos = 0
        for idx in reg_indices:
            reg_pos += idx
            val = struct.unpack_from(ptr_fmt, data, pos)[0]
            pos += ptr_size
            rname = reg_names[reg_pos] if reg_pos < len(reg_names) else f"reg{reg_pos}"
            running_regs[rname] = val
            reg_pos += 1

        mem_reads: list[MemoryAccess] = []
        mem_writes: list[MemoryAccess] = []

        if mem_accesses > 0:
            if pos + mem_accesses > total:
                break
            mem_flags = list(data[pos : pos + mem_accesses])
            pos += mem_accesses

            if pos + mem_accesses * ptr_size > total:
                break
            mem_addrs = [struct.unpack_from(ptr_fmt, data, pos + i * ptr_size)[0] for i in range(mem_accesses)]
            pos += mem_accesses * ptr_size

            if pos + mem_accesses * ptr_size > total:
                break
            mem_old = [struct.unpack_from(ptr_fmt, data, pos + i * ptr_size)[0] for i in range(mem_accesses)]
            pos += mem_accesses * ptr_size

            for i in range(mem_accesses):
                is_unchanged = bool(mem_flags[i] & 0x01)
                if is_unchanged:
                    mem_reads.append(
                        MemoryAccess(
                            address=mem_addrs[i],
                            value=f"0x{mem_old[i]:x}",
                            size=ptr_size,
                            access="read",
                        )
                    )
                else:
                    if pos + ptr_size > total:
                        break
                    new_val = struct.unpack_from(ptr_fmt, data, pos)[0]
                    pos += ptr_size
                    mem_writes.append(
                        MemoryAccess(
                            address=mem_addrs[i],
                            value=f"0x{new_val:x}",
                            size=ptr_size,
                            access="write",
                        )
                    )

        pc = running_regs.get(pc_reg, 0)
        mnemonic, operands = try_disassemble_bytes(opcodes, pc, arch)
        disasm = f"{mnemonic} {operands}".strip() if mnemonic else f"bytes:{opcodes.hex()}"

        events.append(
            TraceEvent(
                seq=len(events),
                address=pc,
                mnemonic=mnemonic.lower(),
                operands=operands,
                disasm=disasm,
                raw_bytes=opcodes.hex(),
                regs=dict(running_regs),
                mem_reads=mem_reads,
                mem_writes=mem_writes,
                thread_id=cur_tid,
            )
        )

    return Trace(
        name=name or Path(path).name or "x64dbg_trace",
        path=path,
        format="x64dbg-bin",
        arch=arch,
        events=events,
        metadata=header,
    )


def parse_x64dbg_text(text: str, name: str, path: str = "") -> Trace:
    """Parse x64dbg text trace logs (`ADDR | DISASM | REG=VAL ...`)."""
    events: list[TraceEvent] = []
    running_regs: dict[str, int] = {}
    arch = "x86_64"

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        m = _TEXT_PIPE_RE.match(line)
        if not m:
            continue
        addr = int(m.group("addr"), 16)
        disasm = m.group("disasm").strip()
        rest = m.group("rest") or ""
        tid = int(m.group("tid")) if m.group("tid") else 0

        for rm in _REG_KV_RE.finditer(rest):
            rk = rm.group(1).lower()
            rv = int(rm.group(2), 16)
            running_regs[rk] = rv
            if rk == "eip":
                arch = "x86"

        mnemonic, operands = split_disasm(disasm)
        events.append(
            TraceEvent(
                seq=len(events),
                address=addr,
                mnemonic=mnemonic,
                operands=operands,
                disasm=disasm,
                regs=dict(running_regs),
                thread_id=tid,
            )
        )

    return Trace(
        name=name or Path(path).name or "x64dbg_text",
        path=path,
        format="x64dbg-text",
        arch=arch,
        events=events,
    )
