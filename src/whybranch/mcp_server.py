"""Zero-dependency Model Context Protocol (MCP) Server for WhyBranch.

Speaks JSON-RPC 2.0 over stdio (auto-detects both newline-delimited JSON and
Content-Length framing for universal compatibility with Claude Desktop, Cursor,
Claude Code, Antigravity, Windsurf, and VS Code Copilot).
"""

from __future__ import annotations

import json
import sys
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from whybranch import __version__
from whybranch.disasm import canonical_reg, extract_dest_register
from whybranch.ecosystem import export_handoff
from whybranch.engine.consensus import consensus_diff_traces
from whybranch.engine.differ import diff_traces
from whybranch.formatters.terminal import format_ai, format_consensus_ai
from whybranch.models import DiffOptions, DiffResult, Trace
from whybranch.parsers import load_trace
from whybranch.recorders import (
    CAPTURE_BACKENDS,
    SUPPORTED_RECORDERS,
    build_capture_plan,
    capture_and_diff,
    detect_available_backends,
    generate_recorder_script,
    record_python_script,
)
from whybranch.recorders.capture import split_command_str
from whybranch.symbols import enrich_trace_with_symbols, load_symbols

SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")


@dataclass
class _Session:
    session_id: str
    trace_a: Trace
    trace_b: Trace
    result: DiffResult


class WhyBranchMCPServer:
    """Stateful MCP server exposing differential execution analysis tools."""

    def __init__(self) -> None:
        self._sessions: dict[str, _Session] = {}

    # ------------------------------------------------------------------
    # Tool registry & schemas
    # ------------------------------------------------------------------
    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "diff_traces",
                "description": (
                    "Align two execution traces (Trace A vs Trace B), automatically rebase ASLR "
                    "offsets, fold identical loops, strip ~99% identical instructions, and return "
                    "a concise 5-line executive diagnosis plus ranked branch divergence points. "
                    "Supports JSONL, Tenet .trace, x64dbg .trace64/.trace32, DynamoRIO drcov, "
                    "GDB/LLDB/WinDbg logs, Frida Stalker JSON, and Python traces."
                ),
                "annotations": {"readOnlyHint": True, "idempotentHint": True},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "trace_a": {"type": "string", "description": "Absolute or workspace path to Trace A (e.g. failing run)."},
                        "trace_b": {"type": "string", "description": "Absolute or workspace path to Trace B (e.g. succeeding run)."},
                        "label_a": {"type": "string", "default": "Run A (Fail)"},
                        "label_b": {"type": "string", "default": "Run B (Success)"},
                        "base_a": {"type": "string", "description": "Optional explicit hex base address for Trace A."},
                        "base_b": {"type": "string", "description": "Optional explicit hex base address for Trace B."},
                        "auto_rebase": {"type": "boolean", "default": True},
                        "fold_loops": {"type": "boolean", "default": True},
                        "include_loop_variances": {"type": "boolean", "default": False},
                        "anchor": {"type": "string", "description": "Optional symbol or hex address to start alignment from."},
                        "ignore_modules": {"type": "array", "items": {"type": "string"}},
                        "ignore_funcs": {"type": "array", "items": {"type": "string"}},
                        "symbols": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Optional symbol/struct maps or PE/ELF binaries (.json, .dd64, .map, .nm, .dll, .so) for function & struct-field enrichment.",
                        },
                        "max_divergences": {"type": "integer", "default": 15},
                    },
                    "required": ["trace_a", "trace_b"],
                },
            },
            {
                "name": "inspect_divergence",
                "description": (
                    "Deep-dive into a specific divergence ID from a prior `diff_traces` session "
                    "(or fresh trace paths). Returns aligned context before the fork, condition/branch "
                    "instructions, exact register/flag/memory/local deltas, causal back-slice, and "
                    "Run A vs Run B path previews."
                ),
                "annotations": {"readOnlyHint": True, "idempotentHint": True},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": {"type": "string", "description": "Session ID returned by `diff_traces` or `record_python_diff`."},
                        "trace_a": {"type": "string", "description": "Optional path to Trace A if not using session_id."},
                        "trace_b": {"type": "string", "description": "Optional path to Trace B if not using session_id."},
                        "divergence_id": {"type": "integer", "default": 1, "description": "1-based ranked divergence ID."},
                    },
                },
            },
            {
                "name": "backtrace_value",
                "description": (
                    "Walk backward through the aligned execution trace before a divergence to locate "
                    "where a specific register (e.g. 'rcx', 'eax'), memory expression ('[rcx+0x44]'), "
                    "or source variable ('user.verified') was written and first diverged between A and B."
                ),
                "annotations": {"readOnlyHint": True, "idempotentHint": True},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": {"type": "string", "description": "Session ID returned by `diff_traces`."},
                        "divergence_id": {"type": "integer", "default": 1},
                        "variable": {
                            "type": "string",
                            "description": "Optional register, memory expression, or local variable name to trace. Omit to trace all relevant diverging values.",
                        },
                        "max_steps": {"type": "integer", "default": 200, "description": "How far backward to scan before the fork."},
                    },
                    "required": ["session_id"],
                },
            },
            {
                "name": "diff_call_tree",
                "description": (
                    "Compare high-level function call trees and return values between Trace A and Trace B "
                    "(functions called exclusively in A or B, call-count deltas, and differing return values)."
                ),
                "annotations": {"readOnlyHint": True, "idempotentHint": True},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": {"type": "string"},
                        "trace_a": {"type": "string"},
                        "trace_b": {"type": "string"},
                    },
                },
            },
            {
                "name": "summarize_trace",
                "description": (
                    "Inspect metadata of a single execution trace file: detected format, CPU architecture, "
                    "total step count, unique locations, loaded modules, thread IDs, and top functions."
                ),
                "annotations": {"readOnlyHint": True, "idempotentHint": True},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "trace_path": {"type": "string", "description": "Path to the trace file."},
                        "format": {"type": "string", "default": "auto"},
                        "symbols": {"type": "array", "items": {"type": "string"}, "description": "Optional symbol maps or PE/ELF binaries."},
                    },
                    "required": ["trace_path"],
                },
            },
            {
                "name": "query_trace_window",
                "description": (
                    "Read a bounded slice of trace events from Trace A or Trace B in a session "
                    "(by step sequence range or matching symbol/address substring) without flooding context."
                ),
                "annotations": {"readOnlyHint": True, "idempotentHint": True},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": {"type": "string"},
                        "side": {"type": "string", "enum": ["a", "b"], "default": "a"},
                        "start_seq": {"type": "integer", "default": 0},
                        "limit": {"type": "integer", "default": 25},
                        "filter_text": {"type": "string", "description": "Optional substring filter on address, symbol, or instruction."},
                    },
                    "required": ["session_id"],
                },
            },
            {
                "name": "generate_recorder",
                "description": (
                    "Generate a ready-to-use execution trace capture script for GDB, LLDB, x64dbg, "
                    "Frida Stalker, WinDbg, or Python tailored to a target function or address."
                ),
                "annotations": {"readOnlyHint": True, "idempotentHint": True},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tool": {"type": "string", "enum": list(SUPPORTED_RECORDERS)},
                        "target": {"type": "string", "default": "target_function"},
                        "max_steps": {"type": "integer", "default": 20000},
                        "output_trace": {"type": "string", "default": "trace_run.jsonl"},
                    },
                    "required": ["tool"],
                },
            },
            {
                "name": "record_python_diff",
                "description": (
                    "Run a Python script twice with two argument lists (Run A vs Run B), record both "
                    "source-level execution traces automatically, and return the instant differential diagnosis."
                ),
                "annotations": {"readOnlyHint": False},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "script_path": {"type": "string", "description": "Path to Python script to trace."},
                        "args_a": {"type": "array", "items": {"type": "string"}, "default": []},
                        "args_b": {"type": "array", "items": {"type": "string"}, "default": []},
                        "label_a": {"type": "string", "default": "Run A (Fail)"},
                        "label_b": {"type": "string", "default": "Run B (Success)"},
                        "max_steps": {"type": "integer", "default": 50000},
                    },
                    "required": ["script_path"],
                },
            },
            {
                "name": "consensus_diff_traces",
                "description": (
                    "Multi-run N-Fail vs M-Success consensus differential analysis. Compares multiple "
                    "failing traces against multiple succeeding traces, measures intra-group jitter "
                    "(Fail-vs-Fail and Success-vs-Success) to automatically eliminate flaky/non-deterministic "
                    "branches (timers, GC, cache misses), and returns only 100%-consistent root-cause "
                    "branches with disjoint state invariants."
                ),
                "annotations": {"readOnlyHint": True, "idempotentHint": True},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "fail_traces": {"type": "array", "items": {"type": "string"}, "description": "Paths to failing traces (ideally 2+)."},
                        "ok_traces": {"type": "array", "items": {"type": "string"}, "description": "Paths to succeeding traces (ideally 2+)."},
                        "symbols": {"type": "array", "items": {"type": "string"}, "description": "Optional symbol/struct maps or PE/ELF binaries."},
                        "anchor": {"type": "string"},
                        "ignore_modules": {"type": "array", "items": {"type": "string"}},
                        "ignore_funcs": {"type": "array", "items": {"type": "string"}},
                        "max_cross_pairs": {"type": "integer", "default": 16},
                    },
                    "required": ["fail_traces", "ok_traces"],
                },
            },
            {
                "name": "inspect_symbols",
                "description": (
                    "Parse and inspect function symbols and struct-field annotations from JSON maps, "
                    "x64dbg .dd64/.dd32 exports, MSVC .map files, GNU nm outputs, or native Windows PE / Linux ELF binaries."
                ),
                "annotations": {"readOnlyHint": True, "idempotentHint": True},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "symbol_paths": {"type": "array", "items": {"type": "string"}, "description": "One or more symbol file or binary paths."},
                    },
                    "required": ["symbol_paths"],
                },
            },
            {
                "name": "capture_traces",
                "description": (
                    "List available live tracing backends on this host (`list_backends=True`), preview a "
                    "capture plan (`dry_run=True`), or execute live Run A vs Run B capture via python, "
                    "gdb, lldb, frida, drrun, perf (Intel PT), or rr and immediately return the differential diagnosis."
                ),
                "annotations": {"readOnlyHint": False},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "list_backends": {"type": "boolean", "default": False},
                        "backend": {"type": "string", "enum": list(CAPTURE_BACKENDS), "default": "auto"},
                        "cmd_a": {"type": "string", "description": "Command for Run A (Fail), e.g. 'app.py --fail'."},
                        "cmd_b": {"type": "string", "description": "Command for Run B (Success), e.g. 'app.py --ok'."},
                        "target": {"type": "string", "default": "main", "description": "Target function/address for native backends."},
                        "dry_run": {"type": "boolean", "default": False},
                        "symbols": {"type": "array", "items": {"type": "string"}},
                        "max_steps": {"type": "integer", "default": 25000},
                    },
                },
            },
            {
                "name": "export_ecosystem_handoff",
                "description": (
                    "Export a WhyBranch divergence as a ready-to-run handoff for sibling RE ecosystem tools: "
                    "`structlens` (inspect_object & annotate_field calls), `patchbox` (declarative patchbox.toml "
                    "& MCP calls), or `chronolift` (Merkle Time-Tree backward-slice descriptor & VM trace events)."
                ),
                "annotations": {"readOnlyHint": True, "idempotentHint": True},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_tool": {"type": "string", "enum": ["structlens", "patchbox", "chronolift"]},
                        "session_id": {"type": "string"},
                        "trace_a": {"type": "string"},
                        "trace_b": {"type": "string"},
                        "divergence_id": {"type": "integer", "default": 1},
                        "snapshot_path": {"type": "string", "default": "snapshots/target.pbsnap"},
                        "structlens_json_path": {"type": "string", "default": ""},
                    },
                    "required": ["target_tool"],
                },
            },
        ]

    def list_resources(self) -> list[dict[str, Any]]:
        return [
            {
                "uri": "whybranch://formats",
                "name": "WhyBranch Supported Trace Formats",
                "description": "Reference for all supported execution trace formats and JSONL schema.",
                "mimeType": "text/markdown",
            },
            {
                "uri": "whybranch://sessions",
                "name": "Active Trace Diff Sessions",
                "description": "JSON list of cached trace-diff sessions in this MCP server process.",
                "mimeType": "application/json",
            },
        ]

    def read_resource(self, uri: str) -> list[dict[str, Any]]:
        if uri == "whybranch://formats":
            doc = (
                "# WhyBranch Supported Trace Formats\n\n"
                "1. **WhyBranch JSONL** (`.jsonl`, `.wbtrace`) — full registers, memory reads/writes, modules, symbols, or Python source lines.\n"
                "2. **Tenet `.trace`** — comma-separated delta registers & memory (`rip=...,rax=...,mr=addr:bytes,mw=addr:bytes`).\n"
                "3. **x64dbg `.trace64` / `.trace32`** — native binary `TRAC` files (with optional Capstone disassembly) + pipe-delimited text logs.\n"
                "4. **DynamoRIO `drcov` v2** — binary and text basic-block coverage files with module tables.\n"
                "5. **GDB / LLDB / WinDbg Logs** — disassembly + register + WinDbg `ds:...=...` memory logs.\n"
                "6. **Frida Stalker JSON/JSONL** — instruction/block event streams.\n"
                "7. **Gzipped traces** (`.gz`) — transparently decompressed.\n"
            )
            return [{"uri": uri, "mimeType": "text/markdown", "text": doc}]
        if uri == "whybranch://sessions":
            items = [
                {
                    "session_id": sid,
                    "trace_a": s.trace_a.name,
                    "trace_b": s.trace_b.name,
                    "divergences": len(s.result.divergences),
                    "primary_one_liner": s.result.primary_divergence.one_liner if s.result.primary_divergence else "",
                }
                for sid, s in self._sessions.items()
            ]
            return [{"uri": uri, "mimeType": "application/json", "text": json.dumps(items, indent=2)}]
        raise ValueError(f"Unknown resource URI: {uri}")

    def list_prompts(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "diagnose_divergence",
                "description": "Analyze Trace A (fail) vs Trace B (success) and produce a crystal-clear 5-line root-cause diagnosis.",
                "arguments": [
                    {"name": "trace_a", "description": "Path to failing trace", "required": True},
                    {"name": "trace_b", "description": "Path to succeeding trace", "required": True},
                ],
            },
            {
                "name": "setup_trace_capture",
                "description": "Generate an execution trace capture workflow for a user's debugger and target function.",
                "arguments": [
                    {"name": "tool", "description": "Debugger/runtime (gdb, lldb, x64dbg, frida, windbg, python)", "required": True},
                    {"name": "target", "description": "Function name or address to trace", "required": True},
                ],
            },
            {
                "name": "re_suite_workflow",
                "description": "End-to-end 3-server MCP workflow combining StructLens + WhyBranch + PatchBox.",
                "arguments": [
                    {"name": "trace_a", "description": "Path to failing trace", "required": True},
                    {"name": "trace_b", "description": "Path to succeeding trace", "required": True},
                    {"name": "structlens_json", "description": "Optional StructLens ObjectGraph JSON path", "required": False},
                ],
            },
        ]

    def get_prompt(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "diagnose_divergence":
            ta = arguments.get("trace_a", "<trace_a>")
            tb = arguments.get("trace_b", "<trace_b>")
            return {
                "description": "Differential execution diagnosis workflow",
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": (
                                f"Compare Trace A (`{ta}`) against Trace B (`{tb}`) using WhyBranch:\n"
                                "1. Call `diff_traces` to align the runs and locate the highest-impact divergence.\n"
                                "2. Call `inspect_divergence` on divergence #1 to inspect exact register, flag, and memory deltas.\n"
                                "3. If a register or variable caused the branch, call `backtrace_value` to trace its origin.\n"
                                "4. Report a crisp 5-line explanation stating the exact address/line, condition checked, "
                                "values in Run A vs Run B, and where that differing value originally came from."
                            ),
                        },
                    }
                ],
            }
        if name == "setup_trace_capture":
            tool = arguments.get("tool", "gdb")
            target = arguments.get("target", "target_function")
            return {
                "description": "Generate trace capture script",
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": (
                                f"Call `generate_recorder` with tool=`{tool}` and target=`{target}`, "
                                "then give the user step-by-step instructions to capture Run A (fail) and Run B (success) "
                                "and feed them into `diff_traces`."
                            ),
                        },
                    }
                ],
            }
        if name == "re_suite_workflow":
            ta = arguments.get("trace_a", "<trace_a>")
            tb = arguments.get("trace_b", "<trace_b>")
            sl = arguments.get("structlens_json", "")
            sl_step = f" passing `symbols: ['{sl}']`" if sl else " (or first run StructLens `export_code(format='json')` for semantic field names)"
            return {
                "description": "Unified StructLens + WhyBranch + PatchBox MCP workflow",
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": (
                                f"Run the integrated RE suite loop on `{ta}` vs `{tb}`:\n"
                                f"1. WhyBranch: Call `diff_traces`{sl_step} to isolate the exact diverging branch & memory field.\n"
                                "2. StructLens: If the differing memory operand offset is unnamed, call `export_ecosystem_handoff(target_tool='structlens')` and inspect/annotate it in StructLens.\n"
                                "3. PatchBox: Call `export_ecosystem_handoff(target_tool='patchbox')` to generate the `patchbox.toml` harness and safely verify candidate hooks/patches with ABI auditing and CoW rollback."
                            ),
                        },
                    }
                ],
            }
        raise ValueError(f"Unknown prompt: {name}")

    # ------------------------------------------------------------------
    # Tool implementations
    # ------------------------------------------------------------------
    def _resolve_session(self, args: dict[str, Any]) -> _Session:
        sid = args.get("session_id")
        if sid:
            sess = self._sessions.get(sid)
            if sess is None:
                raise ValueError(f"Unknown session_id '{sid}'. Call `diff_traces` first.")
            return sess
        if args.get("trace_a") and args.get("trace_b"):
            return self._create_session(args)
        raise ValueError("Provide either `session_id` or both `trace_a` and `trace_b`.")

    def _create_session(self, args: dict[str, Any]) -> _Session:
        ta = load_trace(args["trace_a"])
        tb = load_trace(args["trace_b"])
        base_a = int(args["base_a"], 0) if args.get("base_a") else None
        base_b = int(args["base_b"], 0) if args.get("base_b") else None
        opts = DiffOptions(
            label_a=str(args.get("label_a", "Run A (Fail)")),
            label_b=str(args.get("label_b", "Run B (Success)")),
            base_a=base_a,
            base_b=base_b,
            auto_rebase=bool(args.get("auto_rebase", True)),
            fold_loops=bool(args.get("fold_loops", True)),
            include_loop_variances=bool(args.get("include_loop_variances", False)),
            anchor=str(args.get("anchor", "")),
            ignore_modules=list(args.get("ignore_modules") or []),
            ignore_funcs=list(args.get("ignore_funcs") or []),
            symbol_paths=list(args.get("symbols") or []),
            max_divergences=int(args.get("max_divergences", 15)),
        )
        res = diff_traces(ta, tb, opts)
        sid = f"wb_{uuid.uuid4().hex[:8]}"
        sess = _Session(session_id=sid, trace_a=ta, trace_b=tb, result=res)
        self._sessions[sid] = sess
        return sess

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        try:
            if name == "diff_traces":
                sess = self._create_session(arguments)
                res = sess.result
                compact_divs = [
                    {
                        "id": d.id,
                        "kind": d.kind,
                        "score": round(d.score, 1),
                        "location": d.fork_event_a.display_address() if d.fork_event_a else "",
                        "one_liner": d.one_liner,
                        "reconverged": d.reconverged,
                        "divergent_steps_a": d.divergent_steps_a,
                        "divergent_steps_b": d.divergent_steps_b,
                        "top_deltas": [s.to_dict() for s in d.state_deltas[:4]],
                    }
                    for d in res.divergences
                ]
                payload = {
                    "session_id": sess.session_id,
                    "summary_text": format_ai(res),
                    "stats": res.to_dict()["stats"],
                    "executive_summary": res.executive_summary,
                    "divergences": compact_divs,
                }
                return _ok_json(payload)

            if name == "inspect_divergence":
                sess = self._resolve_session(arguments)
                div_id = int(arguments.get("divergence_id", 1))
                div = next((d for d in sess.result.divergences if d.id == div_id), None)
                if div is None:
                    return _err(f"Divergence #{div_id} not found (total: {len(sess.result.divergences)}).")
                return _ok_json({"session_id": sess.session_id, "divergence": div.to_dict()})

            if name == "backtrace_value":
                sess = self._resolve_session(arguments)
                div_id = int(arguments.get("divergence_id", 1))
                div = next((d for d in sess.result.divergences if d.id == div_id), None)
                if div is None:
                    return _err(f"Divergence #{div_id} not found.")
                target_var = str(arguments.get("variable", "")).strip()
                max_steps = int(arguments.get("max_steps", 200))

                if not target_var:
                    return _ok_json({
                        "session_id": sess.session_id,
                        "divergence_id": div_id,
                        "causal_chain": [c.to_dict() for c in div.causal_chain],
                        "state_deltas": [s.to_dict() for s in div.state_deltas[:8]],
                    })

                # Deep scan backward in Trace A & B prior to fork_seq for `target_var`
                history = _deep_backtrace_variable(
                    sess.trace_a, sess.trace_b, div.fork_seq_a, div.fork_seq_b, target_var, max_steps
                )
                return _ok_json({
                    "session_id": sess.session_id,
                    "divergence_id": div_id,
                    "variable": target_var,
                    "events": history,
                })

            if name == "diff_call_tree":
                sess = self._resolve_session(arguments)
                return _ok_json({
                    "session_id": sess.session_id,
                    "call_tree_diff": sess.result.call_tree_diff.to_dict(),
                })

            if name == "summarize_trace":
                tr = load_trace(arguments["trace_path"], fmt=str(arguments.get("format", "auto")))
                syms = list(arguments.get("symbols") or [])
                if syms:
                    enrich_trace_with_symbols(tr, load_symbols(syms))
                return _ok_json(tr.summary())

            if name == "query_trace_window":
                sess = self._resolve_session(arguments)
                side = str(arguments.get("side", "a")).lower()
                tr = sess.trace_a if side == "a" else sess.trace_b
                start = max(0, int(arguments.get("start_seq", 0)))
                limit = max(1, min(200, int(arguments.get("limit", 25))))
                flt = str(arguments.get("filter_text", "")).lower().strip()
                out_events = []
                for ev in tr.events[start:]:
                    if flt:
                        hay = f"{ev.display_address()} {ev.symbol} {ev.display_text()}".lower()
                        if flt not in hay:
                            continue
                    out_events.append(ev.to_compact_dict())
                    if len(out_events) >= limit:
                        break
                return _ok_json({
                    "session_id": sess.session_id,
                    "side": side,
                    "total_steps": len(tr.events),
                    "returned": len(out_events),
                    "events": out_events,
                })

            if name == "generate_recorder":
                script = generate_recorder_script(
                    str(arguments["tool"]),
                    target=str(arguments.get("target", "target_function")),
                    max_steps=int(arguments.get("max_steps", 20_000)),
                    output=str(arguments.get("output_trace", "trace_run.jsonl")),
                )
                return _ok_text(script)

            if name == "record_python_diff":
                script_path = Path(arguments["script_path"])
                if not script_path.exists():
                    return _err(f"Python script not found: {script_path}")
                args_a = [str(x) for x in (arguments.get("args_a") or [])]
                args_b = [str(x) for x in (arguments.get("args_b") or [])]
                max_steps = int(arguments.get("max_steps", 50_000))
                with tempfile.TemporaryDirectory(prefix="whybranch_mcp_") as td:
                    pa = Path(td) / "run_a.jsonl"
                    pb = Path(td) / "run_b.jsonl"
                    rc_a = record_python_script(script_path, args_a, pa, max_steps=max_steps)
                    rc_b = record_python_script(script_path, args_b, pb, max_steps=max_steps)
                    ta = load_trace(pa, name=f"{script_path.name} {' '.join(args_a)}".strip())
                    tb = load_trace(pb, name=f"{script_path.name} {' '.join(args_b)}".strip())
                opts = DiffOptions(
                    label_a=str(arguments.get("label_a", "Run A (Fail)")),
                    label_b=str(arguments.get("label_b", "Run B (Success)")),
                )
                res = diff_traces(ta, tb, opts)
                sid = f"wb_{uuid.uuid4().hex[:8]}"
                self._sessions[sid] = _Session(session_id=sid, trace_a=ta, trace_b=tb, result=res)
                return _ok_json({
                    "session_id": sid,
                    "exit_code_a": rc_a,
                    "exit_code_b": rc_b,
                    "summary_text": format_ai(res),
                    "executive_summary": res.executive_summary,
                    "stats": res.to_dict()["stats"],
                    "divergences": [
                        {
                            "id": d.id,
                            "kind": d.kind,
                            "score": round(d.score, 1),
                            "one_liner": d.one_liner,
                            "top_deltas": [s.to_dict() for s in d.state_deltas[:4]],
                        }
                        for d in res.divergences[:10]
                    ],
                })

            if name == "consensus_diff_traces":
                fail_paths = [str(p) for p in (arguments.get("fail_traces") or [])]
                ok_paths = [str(p) for p in (arguments.get("ok_traces") or [])]
                fail_traces = [load_trace(p) for p in fail_paths]
                ok_traces = [load_trace(p) for p in ok_paths]
                opts = DiffOptions(
                    anchor=str(arguments.get("anchor", "")),
                    ignore_modules=list(arguments.get("ignore_modules") or []),
                    ignore_funcs=list(arguments.get("ignore_funcs") or []),
                    symbol_paths=list(arguments.get("symbols") or []),
                )
                cres = consensus_diff_traces(
                    fail_traces,
                    ok_traces,
                    opts,
                    max_cross_pairs=int(arguments.get("max_cross_pairs", 16)),
                )
                sid = f"wb_{uuid.uuid4().hex[:8]}"
                studio_res = cres.to_studio_diff_result()
                self._sessions[sid] = _Session(
                    session_id=sid,
                    trace_a=fail_traces[0],
                    trace_b=ok_traces[0],
                    result=studio_res,
                )
                payload = cres.to_dict()
                payload["session_id"] = sid
                payload["summary_text"] = format_consensus_ai(cres)
                return _ok_json(payload)

            if name == "inspect_symbols":
                paths = [str(p) for p in (arguments.get("symbol_paths") or [])]
                tbl = load_symbols(paths)
                return _ok_json(tbl.summary())

            if name == "capture_traces":
                if arguments.get("list_backends"):
                    return _ok_json(detect_available_backends())
                cmd_a = str(arguments.get("cmd_a", "")).strip()
                cmd_b = str(arguments.get("cmd_b", "")).strip()
                if not cmd_a or not cmd_b:
                    return _err("Provide both `cmd_a` and `cmd_b`, or set `list_backends: true`.")
                backend = str(arguments.get("backend", "auto"))
                target = str(arguments.get("target", "main"))
                max_steps = int(arguments.get("max_steps", 25_000))
                if arguments.get("dry_run"):
                    pa = build_capture_plan(backend, split_command_str(cmd_a), "trace_a.jsonl", target=target, max_steps=max_steps)
                    pb = build_capture_plan(backend, split_command_str(cmd_b), "trace_b.jsonl", target=target, max_steps=max_steps)
                    return _ok_json({"dry_run": True, "plan_a": pa.to_dict(), "plan_b": pb.to_dict()})

                opts = DiffOptions(symbol_paths=list(arguments.get("symbols") or []))
                ta, tb, res, rc_a, rc_b = capture_and_diff(
                    cmd_a, cmd_b, backend=backend, target=target, max_steps=max_steps, options=opts
                )
                sid = f"wb_{uuid.uuid4().hex[:8]}"
                self._sessions[sid] = _Session(session_id=sid, trace_a=ta, trace_b=tb, result=res)
                return _ok_json({
                    "session_id": sid,
                    "exit_code_a": rc_a,
                    "exit_code_b": rc_b,
                    "summary_text": format_ai(res),
                    "executive_summary": res.executive_summary,
                    "stats": res.to_dict()["stats"],
                    "divergences": [
                        {"id": d.id, "kind": d.kind, "score": round(d.score, 1), "one_liner": d.one_liner}
                        for d in res.divergences[:10]
                    ],
                })

            if name == "export_ecosystem_handoff":
                sess = self._resolve_session(arguments)
                payload = export_handoff(
                    sess.result,
                    str(arguments["target_tool"]),
                    divergence_id=int(arguments.get("divergence_id", 1)),
                    snapshot_path=str(arguments.get("snapshot_path", "snapshots/target.pbsnap")),
                    structlens_json_path=str(arguments.get("structlens_json_path", "")),
                )
                return _ok_json(payload)

            return _err(f"Unknown tool: {name}")
        except Exception as exc:
            return _err(str(exc))

    # ------------------------------------------------------------------
    # JSON-RPC 2.0 dispatcher
    # ------------------------------------------------------------------
    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        # Notifications have no id -> no response
        if req_id is None:
            return None

        try:
            if method == "initialize":
                client_ver = str(params.get("protocolVersion", SUPPORTED_PROTOCOL_VERSIONS[0]))
                proto = client_ver if client_ver in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSIONS[0]
                return _rpc_result(req_id, {
                    "protocolVersion": proto,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"listChanged": False},
                        "prompts": {"listChanged": False},
                    },
                    "serverInfo": {
                        "name": "whybranch",
                        "version": __version__,
                    },
                })
            if method == "ping":
                return _rpc_result(req_id, {})
            if method == "tools/list":
                return _rpc_result(req_id, {"tools": self.list_tools()})
            if method == "tools/call":
                tname = str(params.get("name", ""))
                targs = params.get("arguments") or {}
                return _rpc_result(req_id, self.call_tool(tname, targs))
            if method == "resources/list":
                return _rpc_result(req_id, {"resources": self.list_resources()})
            if method == "resources/read":
                uri = str(params.get("uri", ""))
                return _rpc_result(req_id, {"contents": self.read_resource(uri)})
            if method == "prompts/list":
                return _rpc_result(req_id, {"prompts": self.list_prompts()})
            if method == "prompts/get":
                pname = str(params.get("name", ""))
                pargs = params.get("arguments") or {}
                return _rpc_result(req_id, self.get_prompt(pname, pargs))

            return _rpc_error(req_id, -32601, f"Method not found: {method}")
        except Exception as exc:
            return _rpc_error(req_id, -32603, str(exc))


def _deep_backtrace_variable(
    trace_a: Trace,
    trace_b: Trace,
    fork_seq_a: int,
    fork_seq_b: int,
    variable: str,
    max_steps: int,
) -> list[dict[str, Any]]:
    """Scan backward from fork_seq in Trace A & B for writes/mutations of `variable`."""
    out: list[dict[str, Any]] = []
    var_l = variable.lower().strip()
    start_a = max(0, fork_seq_a - max_steps)
    end_a = min(len(trace_a.events), fork_seq_a + 1)
    start_b = max(0, fork_seq_b - max_steps)
    end_b = min(len(trace_b.events), fork_seq_b + 1)

    if trace_a.is_source_trace:
        prev_a: str | None = None
        for ev in trace_a.events[start_a:end_a]:
            val = ev.locals_state.get(variable)
            if val is not None and val != prev_a:
                out.append({
                    "side": "a",
                    "seq": ev.seq,
                    "location": ev.display_address(),
                    "code": ev.display_text(),
                    "value": val,
                })
                prev_a = val
        prev_b: str | None = None
        for ev in trace_b.events[start_b:end_b]:
            val = ev.locals_state.get(variable)
            if val is not None and val != prev_b:
                out.append({
                    "side": "b",
                    "seq": ev.seq,
                    "location": ev.display_address(),
                    "code": ev.display_text(),
                    "value": val,
                })
                prev_b = val
        return out[-30:]

    canon = canonical_reg(var_l, trace_a.arch)
    for side, tr, s_idx, e_idx in (("a", trace_a, start_a, end_a), ("b", trace_b, start_b, end_b)):
        prev_val: int | None = None
        for ev in tr.events[s_idx:e_idx]:
            # Check register change or write instruction
            cur_val = ev.regs.get(var_l, ev.regs.get(canon))
            dest = extract_dest_register(ev.mnemonic, ev.operands, tr.arch)
            mem_hit = any(
                (m.expr and var_l in m.expr.lower()) or (f"0x{m.address:x}" == var_l)
                for m in (ev.mem_reads + ev.mem_writes)
            )
            if mem_hit or (cur_val is not None and prev_val is not None and cur_val != prev_val) or (dest == canon):
                entry: dict[str, Any] = {
                    "side": side,
                    "seq": ev.seq,
                    "location": ev.display_address(),
                    "instruction": ev.display_text(),
                }
                if cur_val is not None:
                    entry["reg_value"] = f"0x{cur_val:x}"
                if mem_hit:
                    entry["mem_accesses"] = [m.to_dict() for m in (ev.mem_reads + ev.mem_writes)]
                out.append(entry)
            if cur_val is not None:
                prev_val = cur_val
    return out[-40:]


def _ok_json(obj: Any) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": json.dumps(obj, indent=2, ensure_ascii=False)}], "isError": False}


def _ok_text(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": False}


def _err(msg: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": f"Error: {msg}"}], "isError": True}


def _rpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def run_mcp_stdio() -> int:
    """Run WhyBranch MCP JSON-RPC 2.0 server loop on stdin/stdout."""
    server = WhyBranchMCPServer()
    in_buf = sys.stdin.buffer
    out_buf = sys.stdout.buffer
    use_content_length = False

    while True:
        raw_line = in_buf.readline()
        if not raw_line:
            break
        stripped = raw_line.strip()
        if not stripped:
            continue

        # Auto-detect Content-Length vs newline-delimited JSON framing
        if stripped.lower().startswith(b"content-length:"):
            use_content_length = True
            length = int(stripped.split(b":", 1)[1].strip())
            # Consume headers until blank line
            while True:
                hdr = in_buf.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = in_buf.read(length)
        else:
            body = stripped

        try:
            msg = json.loads(body.decode("utf-8"))
        except Exception as exc:
            resp = _rpc_error(None, -32700, f"Parse error: {exc}")
            _write_frame(out_buf, resp, use_content_length)
            continue

        resp = server.handle_message(msg)
        if resp is not None:
            _write_frame(out_buf, resp, use_content_length)

    return 0


def _write_frame(out_buf: Any, obj: dict[str, Any], use_content_length: bool) -> None:
    payload = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    if use_content_length:
        header = f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
        out_buf.write(header + payload)
    else:
        out_buf.write(payload + b"\n")
    out_buf.flush()
