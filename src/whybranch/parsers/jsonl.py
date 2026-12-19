"""Native WhyBranch JSONL / JSON and Frida Stalker trace parser."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from whybranch.disasm import infer_arch_from_regs, split_disasm, try_disassemble_bytes
from whybranch.models import MemoryAccess, ModuleInfo, Trace, TraceEvent


def parse_int(val: Any, default: int = 0) -> int:
    if val is None:
        return default
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return default
        try:
            if s.lower().startswith(("0x", "-0x")):
                return int(s, 16)
            if any(c in s.lower() for c in "abcdef"):
                return int(s, 16)
            return int(s, 10)
        except ValueError:
            try:
                return int(s, 16)
            except ValueError:
                return default
    return default


def _parse_mem_list(items: Any, default_access: str) -> list[MemoryAccess]:
    result: list[MemoryAccess] = []
    if not isinstance(items, list):
        return result
    for item in items:
        if not isinstance(item, dict):
            continue
        addr = parse_int(item.get("addr", item.get("address", 0)))
        raw_val = item.get("value", item.get("val", item.get("bytes", "")))
        if isinstance(raw_val, int):
            val_str = f"0x{raw_val:x}"
        else:
            val_str = str(raw_val)
        result.append(
            MemoryAccess(
                address=addr,
                value=val_str,
                size=int(item.get("size", 0) or 0),
                access=str(item.get("access", default_access)),
                expr=str(item.get("expr", "")),
            )
        )
    return result


def _parse_regs(raw_regs: Any) -> dict[str, int]:
    out: dict[str, int] = {}
    if not isinstance(raw_regs, dict):
        return out
    for k, v in raw_regs.items():
        out[str(k).lower()] = parse_int(v)
    return out


def _parse_modules(raw_mods: Any) -> list[ModuleInfo]:
    mods: list[ModuleInfo] = []
    if not isinstance(raw_mods, list):
        return mods
    for m in raw_mods:
        if not isinstance(m, dict):
            continue
        mods.append(
            ModuleInfo(
                name=str(m.get("name", "")),
                base=parse_int(m.get("base", m.get("start", 0))),
                size=parse_int(m.get("size", 0)),
                path=str(m.get("path", "")),
            )
        )
    return mods


def _parse_structlens_capture(obj: dict[str, Any], name: str, path: str) -> Trace:
    """Parse a StructLens portable capture bundle (`format: structlens-capture-v1`)."""
    arch = str(obj.get("arch", "x86_64"))
    modules = _parse_modules(obj.get("modules"))
    sym_map: dict[int, str] = {}
    for k, v in (obj.get("symbols") or {}).items():
        sym_map[parse_int(k)] = str(v)

    events: list[TraceEvent] = []
    for rec in obj.get("events") or []:
        if not isinstance(rec, dict):
            continue
        ip = parse_int(rec.get("ip", 0))
        mod_off = str(rec.get("module_offset", ""))
        mod = ""
        off_val: int | None = None
        if "+" in mod_off:
            m_part, o_part = mod_off.split("+", 1)
            mod = m_part.strip()
            off_val = parse_int(o_part)

        mnemonic = str(rec.get("mnemonic", "")).strip().lower()
        op_str = str(rec.get("op_str", "")).strip()
        disasm = f"{mnemonic} {op_str}".strip() if mnemonic else str(rec.get("detail", ""))
        raw_bytes = str(rec.get("insn_bytes", "")).replace(" ", "")

        eff_addr = parse_int(rec.get("effective_addr", 0))
        base_addr = parse_int(rec.get("base_addr", 0))
        field_off = int(rec.get("offset", 0) or 0)
        size = int(rec.get("size", 0) or 0)
        kind = str(rec.get("kind", "read")).lower()
        raw_val_hex = str(rec.get("raw_value", "")).strip().lower()

        val_fmt = f"0x{raw_val_hex}" if raw_val_hex else ""
        if raw_val_hex and size in (1, 2, 4, 8) and len(raw_val_hex) == size * 2:
            try:
                val_fmt = f"0x{int.from_bytes(bytes.fromhex(raw_val_hex), 'little'):x}"
            except ValueError:
                pass

        expr = f"[obj+0x{field_off:x}]"
        ma = MemoryAccess(
            address=eff_addr,
            value=val_fmt,
            size=size,
            access="write" if "write" in kind else "read",
            expr=expr,
        )
        mem_reads = [ma] if ma.access == "read" else []
        mem_writes = [ma] if ma.access == "write" else []
        if kind == "read_write":
            mem_reads = [MemoryAccess(eff_addr, val_fmt, size, "read", expr)]
            mem_writes = [MemoryAccess(eff_addr, val_fmt, size, "write", expr)]

        regs: dict[str, int] = {}
        if base_addr:
            regs["obj_base"] = base_addr
        if rec.get("compare_imm") is not None:
            regs["compare_imm"] = parse_int(rec["compare_imm"])

        events.append(
            TraceEvent(
                seq=len(events),
                address=ip,
                module=mod,
                offset=off_val,
                symbol=sym_map.get(ip, ""),
                mnemonic=mnemonic,
                operands=op_str,
                disasm=disasm,
                raw_bytes=raw_bytes,
                regs=regs,
                mem_reads=mem_reads,
                mem_writes=mem_writes,
                thread_id=int(rec.get("thread_id", 0) or 0),
            )
        )

    return Trace(
        name=name or Path(path).name or "structlens_capture",
        path=path,
        format="structlens-capture",
        arch=arch,
        modules=modules,
        events=events,
        metadata={
            "root_addr": obj.get("root_addr", ""),
            "root_size": obj.get("root_size", 0),
            **(obj.get("metadata") or {}),
        },
    )


def _parse_patchbox_trace(obj: dict[str, Any], name: str, path: str) -> Trace:
    """Parse PatchBox `patchbox_trace_fault` or `ExecutionResult` trace JSON."""
    raw_items = obj.get("trace") or obj.get("trace_tail") or []
    arch = str(obj.get("arch", "x86_64"))
    events: list[TraceEvent] = []
    for rec in raw_items:
        if not isinstance(rec, dict):
            continue
        addr = parse_int(rec.get("address", 0))
        disasm = str(rec.get("insn", "")).strip()
        mnemonic = str(rec.get("mnemonic", "")).strip().lower()
        operands = str(rec.get("op_str", "")).strip()
        if disasm and not mnemonic:
            mnemonic, operands = split_disasm(disasm)
        elif not disasm and mnemonic:
            disasm = f"{mnemonic} {operands}".strip()

        regs: dict[str, int] = {}
        if rec.get("sp") is not None:
            regs["rsp" if arch == "x86_64" else "sp"] = parse_int(rec["sp"])
        if rec.get("ret_reg") is not None:
            regs["rax" if arch == "x86_64" else ("x0" if arch == "arm64" else "eax")] = parse_int(rec["ret_reg"])
        if rec.get("return_reg") is not None:
            regs["rax" if arch == "x86_64" else ("x0" if arch == "arm64" else "eax")] = parse_int(rec["return_reg"])

        events.append(
            TraceEvent(
                seq=len(events),
                address=addr,
                mnemonic=mnemonic,
                operands=operands,
                disasm=disasm,
                regs=regs,
            )
        )

    return Trace(
        name=name or Path(path).name or f"patchbox_{obj.get('run_id', 'trace')}",
        path=path,
        format="patchbox",
        arch=arch,
        events=events,
        metadata={k: v for k, v in obj.items() if k not in ("trace", "trace_tail")},
    )


def parse_jsonl_trace(text: str, name: str, path: str = "") -> Trace:
    """Parse WhyBranch JSONL, StructLens captures, PatchBox traces, ChronoLift traces, or Frida Stalker JSON."""
    stripped = text.lstrip()
    records: list[dict[str, Any]] = []
    modules: list[ModuleInfo] = []
    arch = "unknown"
    metadata: dict[str, Any] = {}
    fmt = "jsonl"

    if stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
            if isinstance(doc, dict):
                # 1. StructLens portable capture bundle (`format: structlens-capture-v1`)
                if doc.get("format") == "structlens-capture-v1" or (
                    "root_addr" in doc and "events" in doc and "segments" in doc
                ):
                    return _parse_structlens_capture(doc, name=name, path=path)
                # 2. PatchBox `patchbox_trace_fault` or `ExecutionResult` trace JSON
                if ("trace" in doc and isinstance(doc["trace"], list)) or (
                    "trace_tail" in doc and isinstance(doc["trace_tail"], list)
                ):
                    return _parse_patchbox_trace(doc, name=name, path=path)
                # 3. Standard JSON container with `"events": [...]` (Frida / WhyBranch / ChronoLift)
                if "events" in doc and isinstance(doc["events"], list):
                    records = [r for r in doc["events"] if isinstance(r, dict)]
                    modules = _parse_modules(doc.get("modules"))
                    arch = str(doc.get("arch", "unknown"))
                    metadata = {k: v for k, v in doc.items() if k not in ("events", "modules")}
                    fmt = str(doc.get("format", "frida" if "stalker" in str(doc).lower() else "json"))
                elif "\n" not in stripped.strip():
                    records = [doc]
        except json.JSONDecodeError:
            pass

    if not records and stripped.startswith("["):
        arr = json.loads(stripped)
        if isinstance(arr, list):
            records = [r for r in arr if isinstance(r, dict)]
            fmt = "json"
    elif not records:
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("//"):
                continue
            obj = json.loads(line)
            if not isinstance(obj, dict):
                continue
            rec_type = obj.get("type", "")
            if rec_type in ("header", "meta", "metadata"):
                if "arch" in obj:
                    arch = str(obj["arch"])
                if "modules" in obj:
                    modules.extend(_parse_modules(obj["modules"]))
                if "format" in obj:
                    fmt = str(obj["format"])
                for k, v in obj.items():
                    if k not in ("type", "modules"):
                        metadata[k] = v
                continue
            if rec_type == "module":
                modules.extend(_parse_modules([obj]))
                continue
            records.append(obj)

    events: list[TraceEvent] = []
    running_regs: dict[str, int] = {}
    running_locals: dict[str, str] = {}

    for rec in records:
        addr = parse_int(rec.get("addr", rec.get("address", rec.get("pc", rec.get("rip", rec.get("eip", 0))))))
        module = str(rec.get("module", rec.get("mod", "")))
        offset_raw = rec.get("offset", rec.get("rva"))
        offset = parse_int(offset_raw) if offset_raw is not None else None
        symbol = str(rec.get("symbol", rec.get("sym", "")))
        func = str(rec.get("func", rec.get("function", "")))
        file_name = str(rec.get("file", rec.get("filename", "")))
        line_no = int(rec.get("line", rec.get("lineno", 0)) or 0)
        raw_bytes = str(rec.get("bytes", rec.get("raw_bytes", ""))).replace(" ", "")

        disasm = str(rec.get("disasm", rec.get("insn", rec.get("code", rec.get("text", ""))))).strip()
        mnemonic = str(rec.get("mnemonic", "")).strip().lower()
        operands = str(rec.get("operands", rec.get("op_str", ""))).strip()

        if not disasm and mnemonic:
            disasm = f"{mnemonic} {operands}".strip()
        elif disasm and not mnemonic and not file_name:
            mnemonic, operands = split_disasm(disasm)
        elif not disasm and raw_bytes and addr:
            try:
                m_cs, op_cs = try_disassemble_bytes(bytes.fromhex(raw_bytes), addr, arch if arch != "unknown" else "x86_64")
                if m_cs:
                    mnemonic, operands = m_cs.lower(), op_cs
                    disasm = f"{mnemonic} {operands}".strip()
            except ValueError:
                pass

        # Support both full snapshots ("regs") and incremental deltas ("reg_delta")
        if "reg_delta" in rec and isinstance(rec["reg_delta"], dict):
            running_regs.update(_parse_regs(rec["reg_delta"]))
            regs = dict(running_regs)
        elif "regs" in rec and isinstance(rec["regs"], dict):
            parsed_r = _parse_regs(rec["regs"])
            running_regs.update(parsed_r)
            regs = dict(running_regs)
        else:
            regs = dict(running_regs) if running_regs else {}

        # Source-level local variables (supports full "locals" or delta "locals_delta")
        locals_state: dict[str, str] = {}
        if "locals_delta" in rec and isinstance(rec["locals_delta"], dict):
            for k, v in rec["locals_delta"].items():
                if v is None:
                    running_locals.pop(str(k), None)
                else:
                    running_locals[str(k)] = str(v)
            locals_state = dict(running_locals)
        elif "locals" in rec and isinstance(rec["locals"], dict):
            locals_state = {str(k): str(v) for k, v in rec["locals"].items()}
            running_locals = dict(locals_state)

        mem_reads = _parse_mem_list(rec.get("mem_reads", rec.get("reads", [])), "read")
        mem_writes = _parse_mem_list(rec.get("mem_writes", rec.get("writes", [])), "write")
        # ChronoLift VM TraceEvent fields:
        #   mem_read: [addr, bytes, val] or {"addr": ..., "bytes": ..., "val": ...}
        #   mem_write: [addr, bytes, old_val, new_val] or {"addr": ..., "new_val": ...}
        #   reg_write: [reg_name, old_val, new_val]
        if rec.get("mem_read") is not None:
            mr = rec["mem_read"]
            if isinstance(mr, (list, tuple)) and len(mr) >= 3:
                mem_reads.append(MemoryAccess(parse_int(mr[0]), f"0x{parse_int(mr[2]):x}", int(mr[1]), "read"))
            elif isinstance(mr, dict):
                mem_reads.append(MemoryAccess(parse_int(mr.get("addr", 0)), f"0x{parse_int(mr.get('val', mr.get('value', 0))):x}", int(mr.get("bytes", mr.get("size", 0)) or 0), "read"))
            if fmt in ("jsonl", "json"):
                fmt = "chronolift"
        if rec.get("mem_write") is not None:
            mw = rec["mem_write"]
            if isinstance(mw, (list, tuple)) and len(mw) >= 4:
                mem_writes.append(MemoryAccess(parse_int(mw[0]), f"0x{parse_int(mw[3]):x}", int(mw[1]), "write"))
            elif isinstance(mw, dict):
                mem_writes.append(MemoryAccess(parse_int(mw.get("addr", 0)), f"0x{parse_int(mw.get('new_val', mw.get('value', 0))):x}", int(mw.get("bytes", mw.get("size", 0)) or 0), "write"))
            if fmt in ("jsonl", "json"):
                fmt = "chronolift"
        if rec.get("reg_write") is not None:
            rw = rec["reg_write"]
            if isinstance(rw, (list, tuple)) and len(rw) >= 3:
                rname = str(rw[0]).lower()
                running_regs[rname] = parse_int(rw[2])
                regs = dict(running_regs)
            elif isinstance(rw, dict) and "reg" in rw:
                rname = str(rw["reg"]).lower()
                running_regs[rname] = parse_int(rw.get("new_val", rw.get("value", 0)))
                regs = dict(running_regs)
            if fmt in ("jsonl", "json"):
                fmt = "chronolift"
        # Also support unified "mem" list with {"access": "read"|"write"}
        if "mem" in rec and isinstance(rec["mem"], list):
            for m_item in _parse_mem_list(rec["mem"], "read"):
                if m_item.access == "write":
                    mem_writes.append(m_item)
                else:
                    mem_reads.append(m_item)

        if arch == "unknown":
            if file_name and line_no and addr == 0:
                arch = "python"
            elif regs:
                inferred = infer_arch_from_regs(regs)
                if inferred != "unknown":
                    arch = inferred

        ev_kind = str(rec.get("event", rec.get("kind", "line" if (file_name and addr == 0) else "insn")))
        ret_val = rec.get("return_value", rec.get("ret"))
        ret_str = str(ret_val) if ret_val is not None else None

        ev = TraceEvent(
            seq=len(events),
            address=addr,
            module=module,
            offset=offset,
            symbol=symbol,
            mnemonic=mnemonic if mnemonic else ("line" if file_name and addr == 0 else ""),
            operands=operands,
            disasm=disasm,
            raw_bytes=raw_bytes,
            regs=regs,
            mem_reads=mem_reads,
            mem_writes=mem_writes,
            file=file_name,
            line=line_no,
            func=func,
            locals_state=locals_state,
            event_kind=ev_kind,
            return_value=ret_str,
            thread_id=int(rec.get("tid", rec.get("thread_id", 0)) or 0),
            call_depth=int(rec.get("depth", rec.get("call_depth", 0)) or 0),
        )
        events.append(ev)

    if arch == "unknown" and events:
        arch = "python" if events[0].is_source else "x86_64"

    return Trace(
        name=name or Path(path).name or "trace",
        path=path,
        format=fmt,
        arch=arch,
        modules=modules,
        events=events,
        metadata=metadata,
    )
