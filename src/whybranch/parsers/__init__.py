"""Unified trace loader with automatic format detection and gzip support."""

from __future__ import annotations

import gzip
from pathlib import Path

from whybranch.models import Trace
from whybranch.parsers.debugger_log import parse_debugger_log
from whybranch.parsers.drcov import is_drcov, parse_drcov
from whybranch.parsers.jsonl import parse_jsonl_trace
from whybranch.parsers.tenet import parse_tenet_trace
from whybranch.parsers.x64dbg import is_x64dbg_binary, parse_x64dbg_binary, parse_x64dbg_text


def _detect_text_format(text: str, suffix: str) -> str:
    if suffix in (".jsonl", ".ndjson", ".wbtrace", ".json"):
        return "jsonl"
    if suffix in (".trace", ".tenet"):
        # Double-check if it's actually JSONL or pipe-delimited x64dbg text
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("{") or s.startswith("["):
                return "jsonl"
            if "|" in s and "=" not in s.split("|", 1)[0]:
                return "x64dbg-text"
            return "tenet"
        return "tenet"

    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("{") or s.startswith("["):
            return "jsonl"
        if s.startswith("=>") or s.startswith("->") or s.startswith("0x"):
            return "debugger"
        if "branches:" in s or "instructions:" in s:
            return "debugger"
        if "|" in s and len(s.split("|")) >= 2:
            left = s.split("|", 1)[0].strip()
            if left and all(c in "0123456789abcdefABCDEFxX" for c in left):
                return "x64dbg-text"
        if "=" in s and any(tok in s.lower() for tok in ("rip=", "eip=", "pc=")):
            return "tenet"
        if "`" in s[:24] or "!" in s[:40]:
            return "debugger"
        break
    return "debugger"


def load_trace(path_or_bytes: str | Path | bytes, *, fmt: str = "auto", name: str = "") -> Trace:
    """Load an execution trace from a file path or raw bytes, auto-detecting its format.

    Supported formats:
      - `jsonl` / `json` (WhyBranch native JSONL, Frida Stalker JSON, Python source traces)
      - `tenet` (gaasedelen/tenet delta `.trace`)
      - `x64dbg-bin` (x64dbg `.trace64` / `.trace32` binary format)
      - `x64dbg-text` (x64dbg pipe-delimited text logs)
      - `drcov` (DynamoRIO drcov v2 binary and text BB tables)
      - `debugger` (GDB / LLDB / WinDbg instruction trace logs)
    """
    path_str = ""
    suffix = ""
    if isinstance(path_or_bytes, (str, Path)):
        p = Path(path_or_bytes)
        if not p.exists():
            raise FileNotFoundError(f"Trace file not found: {p}")
        path_str = str(p)
        name = name or p.name
        raw = p.read_bytes()
        if p.suffix.lower() == ".gz" or raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
            suffix = Path(p.stem).suffix.lower()
        else:
            suffix = p.suffix.lower()
    else:
        raw = path_or_bytes
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)

    chosen = fmt.lower() if fmt else "auto"
    if chosen == "auto":
        if is_x64dbg_binary(raw):
            chosen = "x64dbg-bin"
        elif is_drcov(raw):
            chosen = "drcov"
        else:
            text = raw.decode("utf-8", errors="replace")
            chosen = _detect_text_format(text, suffix)
            return _dispatch_text(chosen, text, name, path_str)

    if chosen in ("x64dbg-bin", "trace64", "trace32"):
        return parse_x64dbg_binary(raw, name=name, path=path_str)
    if chosen == "drcov":
        return parse_drcov(raw, name=name, path=path_str)

    text = raw.decode("utf-8", errors="replace")
    return _dispatch_text(chosen, text, name, path_str)


def _dispatch_text(fmt: str, text: str, name: str, path_str: str) -> Trace:
    if fmt in ("jsonl", "json", "frida", "python", "wbtrace"):
        return parse_jsonl_trace(text, name=name, path=path_str)
    if fmt == "tenet":
        return parse_tenet_trace(text, name=name, path=path_str)
    if fmt in ("x64dbg-text", "x64dbg"):
        return parse_x64dbg_text(text, name=name, path=path_str)
    if fmt in ("debugger", "gdb", "lldb", "windbg", "debugger-log"):
        return parse_debugger_log(text, name=name, path=path_str)
    raise ValueError(f"Unsupported trace format: {fmt}")


__all__ = ["load_trace"]
