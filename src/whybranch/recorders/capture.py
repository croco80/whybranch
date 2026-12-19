"""Zero-friction unified live execution capture wrapper (`whybranch capture`).

Auto-detects tracing backends available on the host (`python`, `gdb`, `lldb`,
`frida`, `drrun`/DynamoRIO, `perf` Intel PT, `rr`) and captures Run A vs Run B
in one command without manually copying debugger scripts.
"""

from __future__ import annotations

import importlib.util
import shlex
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from whybranch.engine.differ import diff_traces
from whybranch.models import DiffOptions, DiffResult, Trace
from whybranch.parsers import load_trace
from whybranch.recorders.python_tracer import record_python_script
from whybranch.recorders.templates import generate_recorder_script

CAPTURE_BACKENDS = ("auto", "python", "gdb", "lldb", "frida", "drrun", "perf", "rr")


@dataclass
class CapturePlan:
    """Concrete command plan (and optional helper script) for capturing one trace."""

    backend: str
    command: list[str]
    output_path: str
    helper_script_name: str = ""
    helper_script_content: str = ""
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "command": self.command,
            "output_path": self.output_path,
            "helper_script_name": self.helper_script_name,
            "notes": self.notes,
        }


def detect_available_backends() -> dict[str, dict[str, Any]]:
    """Inspect the local machine for supported live trace capture backends."""
    has_frida_py = importlib.util.find_spec("frida") is not None
    frida_cli = shutil.which("frida")

    backends = {
        "python": {
            "available": True,
            "executable": sys.executable,
            "targets": "Python scripts (.py) via built-in sys.settrace",
            "zero_setup": True,
        },
        "gdb": {
            "available": shutil.which("gdb") is not None,
            "executable": shutil.which("gdb") or "",
            "targets": "Native C/C++/Rust ELF/PE binaries (instruction + register trace)",
            "zero_setup": False,
        },
        "lldb": {
            "available": shutil.which("lldb") is not None,
            "executable": shutil.which("lldb") or "",
            "targets": "Native macOS/Linux/Windows binaries (instruction + register trace)",
            "zero_setup": False,
        },
        "frida": {
            "available": bool(frida_cli or has_frida_py),
            "executable": frida_cli or ("python:frida" if has_frida_py else ""),
            "targets": "Native executables via Frida Stalker dynamic instrumentation",
            "zero_setup": False,
        },
        "drrun": {
            "available": shutil.which("drrun") is not None,
            "executable": shutil.which("drrun") or "",
            "targets": "Native binaries via DynamoRIO drcov basic-block coverage",
            "zero_setup": False,
        },
        "perf": {
            "available": shutil.which("perf") is not None and sys.platform.startswith("linux"),
            "executable": shutil.which("perf") or "",
            "targets": "Linux hardware Intel PT branch tracing (`perf record -e intel_pt//`)",
            "zero_setup": False,
        },
        "rr": {
            "available": shutil.which("rr") is not None and sys.platform.startswith("linux"),
            "executable": shutil.which("rr") or "",
            "targets": "Linux deterministic record-and-replay via Mozilla rr + GDB",
            "zero_setup": False,
        },
    }
    return backends


def split_command_str(cmd: str) -> list[str]:
    """Split a command string safely across Windows and POSIX."""
    parts = shlex.split(cmd, posix=(sys.platform != "win32"))
    return [p.strip('"').strip("'") for p in parts if p.strip()]


def resolve_auto_backend(cmd_parts: list[str]) -> str:
    """Choose the best available capture backend for `cmd_parts`."""
    if not cmd_parts:
        return "python"
    first = cmd_parts[0].lower()
    if first.endswith(".py") or Path(first).stem in ("python", "python3", "py"):
        return "python"

    avail = detect_available_backends()
    for candidate in ("gdb", "lldb", "drrun", "frida", "perf", "rr"):
        if avail[candidate]["available"]:
            return candidate
    raise RuntimeError(
        "No native capture backend found in PATH (checked: gdb, lldb, drrun, frida, perf, rr). "
        "Install one of them, trace a Python script with `--backend python`, or pass `--dry-run` "
        "to preview capture commands."
    )


def build_capture_plan(
    backend: str,
    cmd_parts: list[str],
    output_path: str | Path,
    *,
    target: str = "main",
    max_steps: int = 25_000,
    work_dir: str | Path | None = None,
) -> CapturePlan:
    """Build a concrete CapturePlan (command + optional helper script) for any supported backend."""
    b = backend.lower().strip()
    if b == "auto":
        b = resolve_auto_backend(cmd_parts)
    out_p = str(Path(output_path).resolve())
    wdir = Path(work_dir) if work_dir else Path(output_path).resolve().parent

    if b == "python":
        # Strip leading `python` executable if user passed `"python script.py --flag"`
        py_args = list(cmd_parts)
        if py_args and Path(py_args[0]).stem.lower() in ("python", "python3", "py"):
            py_args = py_args[1:]
        return CapturePlan(
            backend="python",
            command=[
                sys.executable, "-m", "whybranch.recorders.python_tracer",
                "--out", out_p, "--max-steps", str(max_steps), "--", *py_args,
            ],
            output_path=out_p,
            notes="Zero-dependency live Python sys.settrace capture",
        )

    if b == "gdb":
        script_name = "wb_capture_gdb.py"
        script_path = str(wdir / script_name)
        script = generate_recorder_script("gdb", target=target, max_steps=max_steps, output=out_p)
        exe = cmd_parts[0]
        exe_args = cmd_parts[1:]
        cmd = [
            "gdb", "-q", "--batch",
            "-ex", f"source {script_path}",
            "-ex", "set pagination off",
            "-ex", f"wb-record {out_p} {target} {max_steps}",
            "--args", exe, *exe_args,
        ]
        return CapturePlan(
            backend="gdb",
            command=cmd,
            output_path=out_p,
            helper_script_name=script_name,
            helper_script_content=script,
            notes=f"GDB batch capture breaking on `{target}`",
        )

    if b == "lldb":
        script_name = "wb_capture_lldb.py"
        script_path = str(wdir / script_name)
        script = generate_recorder_script("lldb", target=target, max_steps=max_steps, output=out_p)
        exe = cmd_parts[0]
        exe_args = cmd_parts[1:]
        cmd = [
            "lldb", "--batch",
            "-o", f"command script import {script_path}",
            "-o", f"breakpoint set --name {target}",
            "-o", "run",
            "-o", f"wb-record {out_p} {max_steps}",
            "--", exe, *exe_args,
        ]
        return CapturePlan(
            backend="lldb",
            command=cmd,
            output_path=out_p,
            helper_script_name=script_name,
            helper_script_content=script,
            notes=f"LLDB batch capture breaking on `{target}`",
        )

    if b == "frida":
        script_name = "wb_capture_frida.js"
        script_path = str(wdir / script_name)
        script = generate_recorder_script("frida", target=target, max_steps=max_steps, output=out_p)
        cmd = ["frida", "-f", cmd_parts[0], "-l", script_path, "-q", "--", *cmd_parts[1:]]
        return CapturePlan(
            backend="frida",
            command=cmd,
            output_path=out_p,
            helper_script_name=script_name,
            helper_script_content=script,
            notes=f"Frida Stalker capture attached to `{target}`",
        )

    if b == "drrun":
        logdir = str(wdir / f"drcov_{Path(output_path).stem}")
        cmd = ["drrun", "-t", "drcov", "-logdir", logdir, "--", *cmd_parts]
        return CapturePlan(
            backend="drrun",
            command=cmd,
            output_path=logdir,
            notes="DynamoRIO drcov basic-block coverage capture",
        )

    if b == "perf":
        perf_data = str(wdir / f"{Path(output_path).stem}.perf.data")
        cmd = ["perf", "record", "-e", "intel_pt//u", "-o", perf_data, "--", *cmd_parts]
        return CapturePlan(
            backend="perf",
            command=cmd,
            output_path=out_p,
            notes=f"Linux Intel PT hardware branch capture (export via `perf script --itrace=b -i {perf_data} > {out_p}`)",
        )

    if b == "rr":
        cmd = ["rr", "record", *cmd_parts]
        return CapturePlan(
            backend="rr",
            command=cmd,
            output_path=out_p,
            notes="Mozilla rr deterministic record (replay with `rr replay` + WhyBranch GDB script)",
        )

    raise ValueError(f"Unsupported capture backend '{backend}'. Choose from: {', '.join(CAPTURE_BACKENDS)}")


def execute_capture_plan(plan: CapturePlan, *, timeout: int = 120) -> tuple[int, Path]:
    """Execute a CapturePlan and return (exit_code, path_to_captured_trace)."""
    out_p = Path(plan.output_path)
    out_p.parent.mkdir(parents=True, exist_ok=True)

    if plan.backend == "python":
        # Extract script & args after `--`
        sep_idx = plan.command.index("--")
        script_and_args = plan.command[sep_idx + 1 :]
        if not script_and_args:
            raise ValueError("No Python script specified in capture command.")
        max_steps_idx = plan.command.index("--max-steps")
        max_steps = int(plan.command[max_steps_idx + 1])
        rc = record_python_script(script_and_args[0], script_and_args[1:], out_p, max_steps=max_steps)
        return rc, out_p

    if plan.helper_script_name and plan.helper_script_content:
        helper_path = out_p.parent / plan.helper_script_name
        helper_path.write_text(plan.helper_script_content, encoding="utf-8")

    if plan.backend == "drrun":
        out_p.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(plan.command, capture_output=True, text=True, timeout=timeout)
        logs = sorted(out_p.glob("drcov*.log"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not logs:
            raise RuntimeError(f"drrun finished (rc={proc.returncode}) but produced no drcov*.log in {out_p}")
        return proc.returncode, logs[0]

    if plan.backend == "perf":
        proc = subprocess.run(plan.command, capture_output=True, text=True, timeout=timeout)
        perf_data = out_p.parent / f"{out_p.stem}.perf.data"
        export = subprocess.run(
            ["perf", "script", "--itrace=b", "-i", str(perf_data)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        out_p.write_text(export.stdout, encoding="utf-8")
        return proc.returncode, out_p

    proc = subprocess.run(plan.command, capture_output=True, text=True, timeout=timeout)
    if not out_p.exists():
        raise RuntimeError(
            f"Capture backend `{plan.backend}` exited with code {proc.returncode} "
            f"without creating {out_p}.\nstderr: {proc.stderr[:500]}"
        )
    return proc.returncode, out_p


def capture_and_diff(
    cmd_a: str | list[str],
    cmd_b: str | list[str],
    *,
    backend: str = "auto",
    target: str = "main",
    max_steps: int = 25_000,
    options: DiffOptions | None = None,
    out_dir: str | Path | None = None,
) -> tuple[Trace, Trace, DiffResult, int, int]:
    """Capture Run A and Run B live and immediately run differential analysis."""
    parts_a = split_command_str(cmd_a) if isinstance(cmd_a, str) else list(cmd_a)
    parts_b = split_command_str(cmd_b) if isinstance(cmd_b, str) else list(cmd_b)
    chosen = resolve_auto_backend(parts_a) if backend == "auto" else backend.lower()

    if out_dir is not None:
        base_dir = Path(out_dir)
        base_dir.mkdir(parents=True, exist_ok=True)
        plan_a = build_capture_plan(chosen, parts_a, base_dir / "trace_a.jsonl", target=target, max_steps=max_steps, work_dir=base_dir)
        plan_b = build_capture_plan(chosen, parts_b, base_dir / "trace_b.jsonl", target=target, max_steps=max_steps, work_dir=base_dir)
        rc_a, path_a = execute_capture_plan(plan_a)
        rc_b, path_b = execute_capture_plan(plan_b)
        ta = load_trace(path_a, name=f"A: {' '.join(parts_a)}")
        tb = load_trace(path_b, name=f"B: {' '.join(parts_b)}")
    else:
        with tempfile.TemporaryDirectory(prefix="whybranch_cap_") as td:
            td_p = Path(td)
            plan_a = build_capture_plan(chosen, parts_a, td_p / "trace_a.jsonl", target=target, max_steps=max_steps, work_dir=td_p)
            plan_b = build_capture_plan(chosen, parts_b, td_p / "trace_b.jsonl", target=target, max_steps=max_steps, work_dir=td_p)
            rc_a, path_a = execute_capture_plan(plan_a)
            rc_b, path_b = execute_capture_plan(plan_b)
            ta = load_trace(path_a, name=f"A: {' '.join(parts_a)}")
            tb = load_trace(path_b, name=f"B: {' '.join(parts_b)}")

    res = diff_traces(ta, tb, options or DiffOptions())
    return ta, tb, res, rc_a, rc_b
