"""DynamoRIO drcov v2 trace parser (both binary and text BB tables).

Supports:
  DRCOV VERSION: 2
  DRCOV FLAVOR: drcov
  Module Table: version 2|3|4|5, count N
  Columns: id, base, end, entry, ... path
  BB Table: M bbs
  [binary 8-byte entries `<IHH` (start, size, mod_id) OR text `module[ 0]: 0x00002a10, 14`]
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

from whybranch.models import ModuleInfo, Trace, TraceEvent

_TEXT_BB_RE = re.compile(
    r"module\[\s*(?P<mod>\d+)\s*\]\s*:\s*(?:0x)?(?P<start>[0-9a-fA-F]+)\s*,\s*(?P<size>\d+)"
)


def is_drcov(data: bytes) -> bool:
    return data.lstrip().startswith(b"DRCOV VERSION:")


def parse_drcov(data: bytes, name: str, path: str = "") -> Trace:
    """Parse a DynamoRIO drcov v2 file (binary or text BB table)."""
    bb_marker = b"BB Table:"
    idx = data.find(bb_marker)
    if idx == -1:
        raise ValueError("Invalid drcov file: missing 'BB Table:' header")

    line_end = data.find(b"\n", idx)
    if line_end == -1:
        header_bytes = data
        bb_payload = b""
    else:
        header_bytes = data[: line_end + 1]
        bb_payload = data[line_end + 1 :]

    header_text = header_bytes.decode("utf-8", errors="replace")
    modules_by_id: dict[int, ModuleInfo] = {}
    modules: list[ModuleInfo] = []
    bb_count = 0
    columns: list[str] = []
    in_mod_table = False

    for raw_line in header_text.splitlines():
        line = raw_line.strip()
        if line.startswith("Module Table:"):
            in_mod_table = True
            continue
        if line.startswith("Columns:"):
            columns = [c.strip().lower() for c in line.split(":", 1)[1].split(",")]
            continue
        if line.startswith("BB Table:"):
            in_mod_table = False
            m = re.search(r"(\d+)\s+bbs", line)
            if m:
                bb_count = int(m.group(1))
            continue

        if in_mod_table and "," in line:
            parts = [p.strip() for p in line.split(",")]
            if not parts or not parts[0].isdigit():
                continue
            mod_id = int(parts[0])
            # Determine column positions for base/start, end, path
            base_idx = 1
            end_idx = 2
            if columns:
                for ci, col in enumerate(columns):
                    if col in ("base", "start"):
                        base_idx = ci
                    elif col == "end":
                        end_idx = ci
            try:
                base = int(parts[base_idx], 16)
                end = int(parts[end_idx], 16)
            except (IndexError, ValueError):
                base, end = 0, 0
            mod_path = parts[-1] if len(parts) > 3 else f"mod{mod_id}"
            mod_name = mod_path.replace("\\", "/").rsplit("/", 1)[-1] or f"mod{mod_id}"
            info = ModuleInfo(
                name=mod_name,
                base=base,
                size=max(0, end - base),
                path=mod_path,
            )
            modules_by_id[mod_id] = info
            modules.append(info)

    events: list[TraceEvent] = []
    # Determine whether BB table is text (`module[  0]: 0x..., size`) or binary (`<IHH`)
    payload_preview = bb_payload[:64].lstrip()
    if payload_preview.startswith(b"module["):
        text_bbs = bb_payload.decode("utf-8", errors="replace")
        for line in text_bbs.splitlines():
            m = _TEXT_BB_RE.search(line)
            if not m:
                continue
            mod_id = int(m.group("mod"))
            start = int(m.group("start"), 16)
            size = int(m.group("size"))
            mod_info = modules_by_id.get(mod_id)
            mod_name = mod_info.name if mod_info else f"mod{mod_id}"
            abs_addr = (mod_info.base + start) if mod_info else start
            events.append(
                TraceEvent(
                    seq=len(events),
                    address=abs_addr,
                    module=mod_name,
                    offset=start,
                    mnemonic="bb",
                    operands=f"size={size}",
                    disasm=f"basic_block {mod_name}+0x{start:x} ({size}B)",
                    event_kind="bb",
                )
            )
    else:
        entry_size = 8
        count = min(bb_count, len(bb_payload) // entry_size) if bb_count > 0 else len(bb_payload) // entry_size
        for i in range(count):
            start, size, mod_id = struct.unpack_from("<IHH", bb_payload, i * entry_size)
            mod_info = modules_by_id.get(mod_id)
            mod_name = mod_info.name if mod_info else f"mod{mod_id}"
            abs_addr = (mod_info.base + start) if mod_info else start
            events.append(
                TraceEvent(
                    seq=len(events),
                    address=abs_addr,
                    module=mod_name,
                    offset=start,
                    mnemonic="bb",
                    operands=f"size={size}",
                    disasm=f"basic_block {mod_name}+0x{start:x} ({size}B)",
                    event_kind="bb",
                )
            )

    return Trace(
        name=name or Path(path).name or "drcov_trace",
        path=path,
        format="drcov",
        arch="x86_64",
        modules=modules,
        events=events,
        metadata={"bb_count": len(events)},
    )
