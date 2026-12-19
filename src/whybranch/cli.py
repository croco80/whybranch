"""WhyBranch CLI — Differential Execution Tracer ('Why Did This Happen?')."""

from __future__ import annotations

import argparse
import glob
import json
import shlex
import sys
import tempfile
from pathlib import Path

from whybranch import __version__
from whybranch.engine.consensus import consensus_diff_traces
from whybranch.engine.differ import diff_traces
from whybranch.ecosystem import export_handoff
from whybranch.formatters.html_report import write_html_report
from whybranch.formatters.terminal import (
    format_ai,
    format_call_tree,
    format_consensus_ai,
    format_consensus_markdown,
    format_consensus_pretty,
    format_divergence_detail,
    format_json,
    format_markdown,
    format_pretty,
    should_use_color,
)
from whybranch.models import DiffOptions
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


def _parse_hex_or_int(val: str | None) -> int | None:
    if not val:
        return None
    return int(val, 0)


def _add_diff_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--label-a", default="Run A (Fail)", help="Display label for Trace A")
    p.add_argument("--label-b", default="Run B (Success)", help="Display label for Trace B")
    p.add_argument("--format-a", default="auto", help="Force parser format for Trace A")
    p.add_argument("--format-b", default="auto", help="Force parser format for Trace B")
    p.add_argument("--base-a", default=None, help="Explicit module base address for Trace A (e.g. 0x7ff641200000)")
    p.add_argument("--base-b", default=None, help="Explicit module base address for Trace B")
    p.add_argument("--no-auto-rebase", action="store_true", help="Disable automatic ASLR slide detection")
    p.add_argument("--no-fold-loops", action="store_true", help="Disable execution loop folding")
    p.add_argument("--include-loops", action="store_true", help="Include pure loop-count variances as divergences")
    p.add_argument("--anchor", default="", help="Start aligning from a specific symbol or hex address")
    p.add_argument("--thread-a", type=int, default=None, help="Filter Trace A to a single thread ID")
    p.add_argument("--thread-b", type=int, default=None, help="Filter Trace B to a single thread ID")
    p.add_argument("--ignore-module", action="append", default=[], help="Module name to ignore (repeatable)")
    p.add_argument("--ignore-func", action="append", default=[], help="Function substring to ignore (repeatable)")
    p.add_argument("-s", "--symbols", action="append", default=[], help="Symbol/struct map or PE/ELF binary (.json, .dd64, .map, .nm, .dll, .so) (repeatable)")
    p.add_argument("--context", type=int, default=6, help="Aligned context instructions before each fork")
    p.add_argument("--preview", type=int, default=8, help="Divergent preview instructions after each fork")
    p.add_argument("--max-divs", type=int, default=25, help="Maximum divergences to report")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colors")


def _options_from_args(args: argparse.Namespace) -> DiffOptions:
    return DiffOptions(
        label_a=args.label_a,
        label_b=args.label_b,
        base_a=_parse_hex_or_int(args.base_a),
        base_b=_parse_hex_or_int(args.base_b),
        auto_rebase=not args.no_auto_rebase,
        fold_loops=not args.no_fold_loops,
        include_loop_variances=args.include_loops,
        anchor=args.anchor,
        thread_a=args.thread_a,
        thread_b=args.thread_b,
        ignore_modules=list(args.ignore_module or []),
        ignore_funcs=list(args.ignore_func or []),
        symbol_paths=list(getattr(args, "symbols", None) or []),
        context_before=args.context,
        preview_after=args.preview,
        max_divergences=args.max_divs,
    )


def _cmd_diff(args: argparse.Namespace) -> int:
    ta = load_trace(args.trace_a, fmt=args.format_a)
    tb = load_trace(args.trace_b, fmt=args.format_b)
    opts = _options_from_args(args)
    res = diff_traces(ta, tb, opts)

    if args.html:
        out_path = write_html_report(res, args.html)
        print(f"Wrote interactive HTML diff report to: {out_path}", file=sys.stderr)

    fmt = args.format.lower()
    use_color = should_use_color(args.no_color)
    if fmt == "ai":
        print(format_ai(res))
    elif fmt == "json":
        print(format_json(res))
    elif fmt in ("md", "markdown"):
        print(format_markdown(res))
    else:
        print(format_pretty(res, use_color=use_color, verbose=args.verbose))
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    ta = load_trace(args.trace_a, fmt=args.format_a)
    tb = load_trace(args.trace_b, fmt=args.format_b)
    opts = _options_from_args(args)
    res = diff_traces(ta, tb, opts)
    print(format_ai(res))
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    ta = load_trace(args.trace_a, fmt=args.format_a)
    tb = load_trace(args.trace_b, fmt=args.format_b)
    opts = _options_from_args(args)
    res = diff_traces(ta, tb, opts)

    target = next((d for d in res.divergences if d.id == args.id), None)
    if target is None:
        print(f"Divergence #{args.id} not found (total divergences: {len(res.divergences)}).", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(target.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(
            format_divergence_detail(
                target,
                res.label_a,
                res.label_b,
                use_color=should_use_color(args.no_color),
                compact=False,
            )
        )
    return 0


def _cmd_calltree(args: argparse.Namespace) -> int:
    ta = load_trace(args.trace_a, fmt=args.format_a)
    tb = load_trace(args.trace_b, fmt=args.format_b)
    opts = _options_from_args(args)
    res = diff_traces(ta, tb, opts)

    if args.json:
        print(json.dumps(res.call_tree_diff.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(
            format_call_tree(
                res.call_tree_diff,
                res.label_a,
                res.label_b,
                use_color=should_use_color(args.no_color),
            )
        )
    return 0


def _cmd_summary(args: argparse.Namespace) -> int:
    tr = load_trace(args.trace, fmt=args.trace_format)
    if args.symbols:
        sym_table = load_symbols(args.symbols)
        enrich_trace_with_symbols(tr, sym_table)
    info = tr.summary()
    if args.json:
        print(json.dumps(info, indent=2, ensure_ascii=False))
        return 0
    print(f"Trace:      {info['name']}")
    print(f"Format:     {info['format']}  (arch={info['arch']})")
    print(f"Steps:      {info['total_steps']:,}  (unique locations: {info['unique_locations']:,})")
    print(f"Threads:    {info['threads']}")
    if info["modules"]:
        print("Modules:")
        for m in info["modules"][:10]:
            print(f"  - {m['name']} @ {m['base']} (size={m['size']})")
    if info["top_functions"]:
        print("Top Functions:")
        for fn in info["top_functions"][:10]:
            print(f"  - {fn['name']}: {fn['steps']:,} steps")
    return 0


def _cmd_record_py(args: argparse.Namespace) -> int:
    target = list(args.command)
    if target and target[0] == "--":
        target = target[1:]
    if not target:
        print("Usage: whybranch record-py -o trace.jsonl -- script.py [args...]", file=sys.stderr)
        return 2
    code = record_python_script(target[0], target[1:], args.out, max_steps=args.max_steps)
    print(f"Recorded Python trace to {args.out} (script exit code: {code})", file=sys.stderr)
    return 0


def _cmd_run_py(args: argparse.Namespace) -> int:
    cmd_a = shlex.split(args.a, posix=False)
    cmd_b = shlex.split(args.b, posix=False)
    # Strip surrounding quotes from shlex on Windows
    cmd_a = [tok.strip('"').strip("'") for tok in cmd_a]
    cmd_b = [tok.strip('"').strip("'") for tok in cmd_b]
    if not cmd_a or not cmd_b:
        print("Both --a and --b commands are required.", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="whybranch_") as td:
        trace_a_path = Path(td) / "run_a.jsonl"
        trace_b_path = Path(td) / "run_b.jsonl"
        record_python_script(cmd_a[0], cmd_a[1:], trace_a_path, max_steps=args.max_steps)
        record_python_script(cmd_b[0], cmd_b[1:], trace_b_path, max_steps=args.max_steps)

        ta = load_trace(trace_a_path, name=f"A: {' '.join(cmd_a)}")
        tb = load_trace(trace_b_path, name=f"B: {' '.join(cmd_b)}")
        res = diff_traces(
            ta,
            tb,
            DiffOptions(label_a=args.label_a, label_b=args.label_b),
        )

        if args.html:
            out_p = write_html_report(res, args.html)
            print(f"Wrote interactive HTML diff report to: {out_p}", file=sys.stderr)

        if args.format == "ai":
            print(format_ai(res))
        elif args.format == "json":
            print(format_json(res))
        elif args.format in ("md", "markdown"):
            print(format_markdown(res))
        else:
            print(format_pretty(res, use_color=should_use_color(args.no_color), verbose=args.verbose))
    return 0


def _cmd_recorder(args: argparse.Namespace) -> int:
    script = generate_recorder_script(
        args.tool,
        target=args.target,
        max_steps=args.max_steps,
        output=args.output_trace,
    )
    if args.out:
        p = Path(args.out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(script, encoding="utf-8")
        print(f"Wrote {args.tool} recorder script to: {p}")
    else:
        print(script)
    return 0


def _expand_trace_globs(items: list[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        matches = sorted(glob.glob(item))
        out.extend(matches if matches else [item])
    return out


def _cmd_consensus(args: argparse.Namespace) -> int:
    fail_paths = _expand_trace_globs(args.fail)
    ok_paths = _expand_trace_globs(args.ok)
    fail_traces = [load_trace(p) for p in fail_paths]
    ok_traces = [load_trace(p) for p in ok_paths]
    opts = DiffOptions(
        label_a=args.label_a,
        label_b=args.label_b,
        auto_rebase=not args.no_auto_rebase,
        fold_loops=not args.no_fold_loops,
        anchor=args.anchor,
        ignore_modules=list(args.ignore_module or []),
        ignore_funcs=list(args.ignore_func or []),
        symbol_paths=list(args.symbols or []),
        max_divergences=args.max_divs,
    )
    res = consensus_diff_traces(fail_traces, ok_traces, opts, max_cross_pairs=args.max_pairs)

    if args.html:
        out_p = write_html_report(res.to_studio_diff_result(), args.html)
        print(f"Wrote interactive HTML consensus report to: {out_p}", file=sys.stderr)

    fmt = args.format.lower()
    if fmt == "ai":
        print(format_consensus_ai(res))
    elif fmt == "json":
        print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    elif fmt in ("md", "markdown"):
        print(format_consensus_markdown(res))
    else:
        print(format_consensus_pretty(res, use_color=should_use_color(args.no_color)))
    return 0


def _cmd_capture(args: argparse.Namespace) -> int:
    if args.list_backends:
        backends = detect_available_backends()
        if args.format == "json":
            print(json.dumps(backends, indent=2))
            return 0
        print("WhyBranch Live Capture Backends:")
        for bname, info in backends.items():
            status = "AVAILABLE" if info["available"] else "not found"
            exe = f" ({info['executable']})" if info["executable"] else ""
            print(f"  - {bname:<8} [{status:<9}] {info['targets']}{exe}")
        return 0

    if not args.a or not args.b:
        print("Provide both --a and --b commands (or use --list-backends).", file=sys.stderr)
        return 2

    parts_a = split_command_str(args.a)
    parts_b = split_command_str(args.b)

    if args.dry_run:
        out_base = Path(args.out_dir or ".")
        plan_a = build_capture_plan(args.backend, parts_a, out_base / "trace_a.jsonl", target=args.target, max_steps=args.max_steps)
        plan_b = build_capture_plan(args.backend, parts_b, out_base / "trace_b.jsonl", target=args.target, max_steps=args.max_steps)
        payload = {"plan_a": plan_a.to_dict(), "plan_b": plan_b.to_dict()}
        if args.format == "json":
            print(json.dumps(payload, indent=2))
        else:
            print(f"Backend: {plan_a.backend} ({plan_a.notes})")
            print(f"  Run A cmd: {' '.join(plan_a.command)}")
            print(f"  Run B cmd: {' '.join(plan_b.command)}")
        return 0

    opts = DiffOptions(
        label_a=args.label_a,
        label_b=args.label_b,
        symbol_paths=list(args.symbols or []),
    )
    _ta, _tb, res, rc_a, rc_b = capture_and_diff(
        parts_a,
        parts_b,
        backend=args.backend,
        target=args.target,
        max_steps=args.max_steps,
        options=opts,
        out_dir=args.out_dir,
    )
    print(f"Captured Run A (exit={rc_a}) and Run B (exit={rc_b}).", file=sys.stderr)

    if args.html:
        out_p = write_html_report(res, args.html)
        print(f"Wrote interactive HTML diff report to: {out_p}", file=sys.stderr)

    if args.format == "ai":
        print(format_ai(res))
    elif args.format == "json":
        print(format_json(res))
    elif args.format in ("md", "markdown"):
        print(format_markdown(res))
    else:
        print(format_pretty(res, use_color=should_use_color(args.no_color), verbose=args.verbose))
    return 0


def _cmd_handoff(args: argparse.Namespace) -> int:
    ta = load_trace(args.trace_a, fmt=args.format_a)
    tb = load_trace(args.trace_b, fmt=args.format_b)
    opts = _options_from_args(args)
    res = diff_traces(ta, tb, opts)
    payload = export_handoff(
        res,
        args.target_tool,
        divergence_id=args.id,
        snapshot_path=args.snapshot,
        structlens_json_path=args.structlens_json,
    )
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        if args.target_tool == "patchbox" and out_p.suffix.lower() == ".toml":
            out_p.write_text(payload["patchbox_toml"], encoding="utf-8")
        else:
            out_p.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Wrote {args.target_tool} handoff to: {out_p}", file=sys.stderr)
    else:
        if args.target_tool == "patchbox" and args.toml_only:
            print(payload["patchbox_toml"])
        else:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def _cmd_studio(args: argparse.Namespace) -> int:
    from whybranch.studio.server import run_studio_server

    initial_result = None
    if args.trace_a and args.trace_b:
        ta = load_trace(args.trace_a)
        tb = load_trace(args.trace_b)
        initial_result = diff_traces(
            ta,
            tb,
            DiffOptions(
                label_a=args.label_a,
                label_b=args.label_b,
                symbol_paths=list(args.symbols or []),
            ),
        )
    run_studio_server(
        initial_result=initial_result,
        host=args.host,
        port=args.port,
        open_browser=not args.no_open,
    )
    return 0


def _cmd_mcp(_args: argparse.Namespace) -> int:
    from whybranch.mcp_server import run_mcp_stdio

    return run_mcp_stdio()


def _find_examples_dir() -> Path | None:
    candidates = [
        Path.cwd() / "examples",
        Path(__file__).resolve().parents[2] / "examples",
    ]
    for c in candidates:
        if c.is_dir():
            return c
    return None


def _cmd_demo(args: argparse.Namespace) -> int:
    ex_dir = _find_examples_dir()
    if ex_dir is None:
        print("Bundled `examples/` directory not found. Run from the repository root.", file=sys.stderr)
        return 1

    kind = args.kind.lower()
    if kind == "consensus":
        cdir = ex_dir / "x86_consensus_flaky"
        fail_traces = [load_trace(cdir / f"fail_{i}.jsonl") for i in (1, 2, 3)]
        ok_traces = [load_trace(cdir / f"ok_{i}.jsonl") for i in (1, 2, 3)]
        sym_file = ex_dir / "x86_item_check" / "game.symbols.json"
        sym_paths = [str(sym_file)] if sym_file.exists() else []
        cres = consensus_diff_traces(fail_traces, ok_traces, DiffOptions(symbol_paths=sym_paths))
        if args.html:
            out_p = write_html_report(cres.to_studio_diff_result(), args.html)
            print(f"Wrote interactive HTML consensus report to: {out_p}", file=sys.stderr)
        if args.format == "ai":
            print(format_consensus_ai(cres))
        elif args.format == "json":
            print(json.dumps(cres.to_dict(), indent=2, ensure_ascii=False))
        elif args.format in ("md", "markdown"):
            print(format_consensus_markdown(cres))
        else:
            print(format_consensus_pretty(cres, use_color=should_use_color(args.no_color)))
        return 0

    if kind == "python":
        script = ex_dir / "python_order_checkout" / "checkout.py"
        if not script.exists():
            print(f"Demo script missing: {script}", file=sys.stderr)
            return 1
        with tempfile.TemporaryDirectory(prefix="whybranch_demo_") as td:
            pa = Path(td) / "fail.jsonl"
            pb = Path(td) / "ok.jsonl"
            record_python_script(script, ["--user", "alice", "--coupon", "SAVE20"], pa)
            record_python_script(script, ["--user", "bob", "--coupon", "SAVE20"], pb)
            ta = load_trace(pa, name="checkout.py (alice — failed)")
            tb = load_trace(pb, name="checkout.py (bob — succeeded)")
            res = diff_traces(ta, tb, DiffOptions(label_a="Alice (Fail)", label_b="Bob (Success)"))
    else:
        demo_map = {
            "x86": ("x86_item_check/run_a_fail.jsonl", "x86_item_check/run_b_ok.jsonl", "Run A (Item Blocked)", "Run B (Item Used)", "x86_item_check/game.symbols.json"),
            "tenet": ("tenet_protocol_check/run_a_reject.trace", "tenet_protocol_check/run_b_accept.trace", "Run A (Packet Rejected)", "Run B (Packet Accepted)", ""),
            "drcov": ("drcov_parser/run_a_error.drcov", "drcov_parser/run_b_valid.drcov", "Run A (Parse Error)", "Run B (Parse OK)", "drcov_parser/parser.symbols.json"),
            "gdb": ("gdb_feature_gate/run_a_denied.log", "gdb_feature_gate/run_b_allowed.log", "Run A (Denied)", "Run B (Allowed)", ""),
        }
        if kind not in demo_map:
            print(f"Unknown demo '{kind}'. Choose from: x86, tenet, python, drcov, gdb, consensus", file=sys.stderr)
            return 2
        fa, fb, la, lb, sym_rel = demo_map[kind]
        ta = load_trace(ex_dir / fa)
        tb = load_trace(ex_dir / fb)
        sym_paths = [str(ex_dir / sym_rel)] if (sym_rel and (ex_dir / sym_rel).exists()) else []
        res = diff_traces(ta, tb, DiffOptions(label_a=la, label_b=lb, symbol_paths=sym_paths))

    if args.html:
        out_p = write_html_report(res, args.html)
        print(f"Wrote interactive HTML diff report to: {out_p}", file=sys.stderr)

    if args.format == "ai":
        print(format_ai(res))
    elif args.format == "json":
        print(format_json(res))
    elif args.format in ("md", "markdown"):
        print(format_markdown(res))
    else:
        print(format_pretty(res, use_color=should_use_color(args.no_color), verbose=args.verbose))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="whybranch",
        description="WhyBranch — Differential Execution Tracer ('Why Did This Happen?')",
    )
    parser.add_argument("-V", "--version", action="version", version=f"whybranch {__version__}")

    sub = parser.add_subparsers(dest="subcommand", required=True)

    # diff
    p_diff = sub.add_parser("diff", help="Align two execution traces and pinpoint divergence points")
    p_diff.add_argument("trace_a", help="Trace A file path (e.g. failing run)")
    p_diff.add_argument("trace_b", help="Trace B file path (e.g. succeeding run)")
    p_diff.add_argument("-f", "--format", choices=["pretty", "ai", "json", "markdown", "md"], default="pretty")
    p_diff.add_argument("--html", default=None, help="Also export a standalone offline interactive HTML report")
    p_diff.add_argument("-v", "--verbose", action="store_true", help="Show all divergences and full context")
    _add_diff_flags(p_diff)
    p_diff.set_defaults(func=_cmd_diff)

    # explain
    p_exp = sub.add_parser("explain", help="Output a 5-line AI/human executive diagnosis of why runs diverged")
    p_exp.add_argument("trace_a", help="Trace A file path")
    p_exp.add_argument("trace_b", help="Trace B file path")
    _add_diff_flags(p_exp)
    p_exp.set_defaults(func=_cmd_explain)

    # inspect
    p_ins = sub.add_parser("inspect", help="Deep-dive into a specific divergence ID (context, state diff, back-slice)")
    p_ins.add_argument("trace_a", help="Trace A file path")
    p_ins.add_argument("trace_b", help="Trace B file path")
    p_ins.add_argument("--id", type=int, default=1, help="Divergence ID to inspect (default: 1)")
    p_ins.add_argument("--json", action="store_true", help="Emit JSON output")
    _add_diff_flags(p_ins)
    p_ins.set_defaults(func=_cmd_inspect)

    # calltree
    p_ct = sub.add_parser("calltree", help="Compare function call trees and return values across two traces")
    p_ct.add_argument("trace_a", help="Trace A file path")
    p_ct.add_argument("trace_b", help="Trace B file path")
    p_ct.add_argument("--json", action="store_true", help="Emit JSON output")
    _add_diff_flags(p_ct)
    p_ct.set_defaults(func=_cmd_calltree)

    # summary
    p_sum = sub.add_parser("summary", help="Inspect format, modules, step count, and hot functions of a single trace")
    p_sum.add_argument("trace", help="Trace file path")
    p_sum.add_argument("--trace-format", default="auto", help="Force trace parser format")
    p_sum.add_argument("-s", "--symbols", action="append", default=[], help="Optional symbol map or PE/ELF binary")
    p_sum.add_argument("--json", action="store_true", help="Emit JSON output")
    p_sum.set_defaults(func=_cmd_summary)

    # consensus (N Fail vs M Success)
    p_con = sub.add_parser("consensus", help="Multi-run N-Fail vs M-Success consensus diffing (eliminates flaky branches!)")
    p_con.add_argument("--fail", nargs="+", required=True, help="One or more failing trace files or globs")
    p_con.add_argument("--ok", nargs="+", required=True, help="One or more succeeding trace files or globs")
    p_con.add_argument("--label-a", default="Fail Group")
    p_con.add_argument("--label-b", default="Success Group")
    p_con.add_argument("-s", "--symbols", action="append", default=[], help="Symbol/struct map or PE/ELF binary")
    p_con.add_argument("--anchor", default="")
    p_con.add_argument("--ignore-module", action="append", default=[])
    p_con.add_argument("--ignore-func", action="append", default=[])
    p_con.add_argument("--no-auto-rebase", action="store_true")
    p_con.add_argument("--no-fold-loops", action="store_true")
    p_con.add_argument("--max-pairs", type=int, default=16, help="Max cross-pairs to analyze (default: 16)")
    p_con.add_argument("--max-divs", type=int, default=20)
    p_con.add_argument("-f", "--format", choices=["pretty", "ai", "json", "markdown", "md"], default="pretty")
    p_con.add_argument("--html", default=None, help="Export standalone interactive HTML report")
    p_con.add_argument("--no-color", action="store_true")
    p_con.set_defaults(func=_cmd_consensus)

    # capture (unified zero-friction live capture)
    p_cap = sub.add_parser("capture", help="One-command live capture & diff via python, gdb, lldb, frida, drrun, perf, or rr")
    p_cap.add_argument("--list-backends", action="store_true", help="List tracing backends detected on this machine")
    p_cap.add_argument("--backend", choices=list(CAPTURE_BACKENDS), default="auto", help="Capture backend (default: auto)")
    p_cap.add_argument("--a", default=None, help='Command for Run A (Fail), e.g. "./app --fail"')
    p_cap.add_argument("--b", default=None, help='Command for Run B (Success), e.g. "./app --ok"')
    p_cap.add_argument("--target", default="main", help="Target function/address to break or hook on (native backends)")
    p_cap.add_argument("--out-dir", default=None, help="Optional directory to persist captured trace files")
    p_cap.add_argument("--dry-run", action="store_true", help="Print capture plan commands without executing")
    p_cap.add_argument("--label-a", default="Run A (Fail)")
    p_cap.add_argument("--label-b", default="Run B (Success)")
    p_cap.add_argument("-s", "--symbols", action="append", default=[], help="Optional symbol map or PE/ELF binary")
    p_cap.add_argument("--max-steps", type=int, default=25_000)
    p_cap.add_argument("-f", "--format", choices=["pretty", "ai", "json", "markdown", "md"], default="pretty")
    p_cap.add_argument("--html", default=None, help="Export standalone interactive HTML report")
    p_cap.add_argument("-v", "--verbose", action="store_true")
    p_cap.add_argument("--no-color", action="store_true")
    p_cap.set_defaults(func=_cmd_capture)

    # record-py
    p_rec = sub.add_parser("record-py", help="Record a live Python script execution into WhyBranch JSONL")
    p_rec.add_argument("-o", "--out", required=True, help="Output JSONL trace file")
    p_rec.add_argument("--max-steps", type=int, default=50_000, help="Maximum traced steps")
    p_rec.add_argument("command", nargs=argparse.REMAINDER, help="-- script.py [args...]")
    p_rec.set_defaults(func=_cmd_record_py)

    # run-py
    p_runpy = sub.add_parser("run-py", help="Record TWO Python runs live and immediately diff them")
    p_runpy.add_argument("--a", required=True, help='Command for Run A, e.g. "app.py --fail"')
    p_runpy.add_argument("--b", required=True, help='Command for Run B, e.g. "app.py --ok"')
    p_runpy.add_argument("--label-a", default="Run A (Fail)")
    p_runpy.add_argument("--label-b", default="Run B (Success)")
    p_runpy.add_argument("-f", "--format", choices=["pretty", "ai", "json", "markdown", "md"], default="pretty")
    p_runpy.add_argument("--html", default=None, help="Export standalone interactive HTML report")
    p_runpy.add_argument("--max-steps", type=int, default=50_000)
    p_runpy.add_argument("-v", "--verbose", action="store_true")
    p_runpy.add_argument("--no-color", action="store_true")
    p_runpy.set_defaults(func=_cmd_run_py)

    # recorder
    p_tmpl = sub.add_parser("recorder", help="Generate ready-to-use trace capture scripts (gdb, lldb, x64dbg, frida, windbg, python)")
    p_tmpl.add_argument("tool", choices=list(SUPPORTED_RECORDERS), help="Target debugger or runtime")
    p_tmpl.add_argument("--target", default="target_function", help="Target symbol or address to break/hook on")
    p_tmpl.add_argument("--max-steps", type=int, default=20_000, help="Max steps to record")
    p_tmpl.add_argument("--output-trace", default="trace_run.jsonl", help="Default output trace filename in script")
    p_tmpl.add_argument("-o", "--out", default=None, help="Write generated script to file instead of stdout")
    p_tmpl.set_defaults(func=_cmd_recorder)

    # handoff (ecosystem interoperability: StructLens, PatchBox, ChronoLift)
    p_ho = sub.add_parser("handoff", help="Export a divergence handoff for StructLens, PatchBox (.toml/MCP), or ChronoLift")
    p_ho.add_argument("target_tool", choices=["structlens", "patchbox", "chronolift"], help="Destination RE ecosystem tool")
    p_ho.add_argument("trace_a", help="Trace A file path")
    p_ho.add_argument("trace_b", help="Trace B file path")
    p_ho.add_argument("--id", type=int, default=1, help="Divergence ID to export (default: 1)")
    p_ho.add_argument("--snapshot", default="snapshots/target.pbsnap", help="Snapshot path for PatchBox handoff")
    p_ho.add_argument("--structlens-json", default="", help="Optional StructLens graph.json path to link into PatchBox")
    p_ho.add_argument("--toml-only", action="store_true", help="Print only raw patchbox.toml (for target_tool=patchbox)")
    p_ho.add_argument("-o", "--out", default=None, help="Write handoff JSON or .toml to file")
    _add_diff_flags(p_ho)
    p_ho.set_defaults(func=_cmd_handoff)

    # studio
    p_st = sub.add_parser("studio", help="Launch the zero-CDN interactive local Visual Trace-Diff Studio")
    p_st.add_argument("trace_a", nargs="?", default=None, help="Optional Trace A file path")
    p_st.add_argument("trace_b", nargs="?", default=None, help="Optional Trace B file path")
    p_st.add_argument("--label-a", default="Run A (Fail)")
    p_st.add_argument("--label-b", default="Run B (Success)")
    p_st.add_argument("-s", "--symbols", action="append", default=[], help="Optional symbol map or PE/ELF binary")
    p_st.add_argument("--host", default="127.0.0.1")
    p_st.add_argument("--port", type=int, default=7744)
    p_st.add_argument("--no-open", action="store_true", help="Do not automatically open browser")
    p_st.set_defaults(func=_cmd_studio)

    # mcp
    p_mcp = sub.add_parser("mcp", help="Run the Model Context Protocol (MCP) server over stdio for AI agents")
    p_mcp.set_defaults(func=_cmd_mcp)

    # demo
    p_demo = sub.add_parser("demo", help="Run a bundled realistic demo (x86, tenet, python, drcov, gdb, consensus)")
    p_demo.add_argument("--kind", choices=["x86", "tenet", "python", "drcov", "gdb", "consensus"], default="x86")
    p_demo.add_argument("-f", "--format", choices=["pretty", "ai", "json", "markdown", "md"], default="pretty")
    p_demo.add_argument("--html", default=None, help="Also export standalone interactive HTML report")
    p_demo.add_argument("-v", "--verbose", action="store_true")
    p_demo.add_argument("--no-color", action="store_true")
    p_demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: list[str] | None = None) -> int:
    # Ensure UTF-8 output on Windows consoles/pipes (e.g. cp1252 in cmd.exe & CI runners)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
