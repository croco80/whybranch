"""Zero-dependency live Python execution tracer using sys.settrace.

Records source lines, function calls, return values, and local variable states
into WhyBranch's native JSONL format so any Python script can be differentially
traced out of the box.
"""

from __future__ import annotations

import json
import linecache
import os
import runpy
import sys
import types
from pathlib import Path
from typing import Any


def _safe_repr(val: Any, max_len: int = 120) -> str:
    try:
        r = repr(val)
    except Exception:
        r = f"<{type(val).__name__}>"
    if len(r) > max_len:
        return r[: max_len - 3] + "..."
    return r


def _snapshot_locals(frame: types.FrameType) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in frame.f_locals.items():
        if k.startswith("__") and k.endswith("__"):
            continue
        if isinstance(v, (types.ModuleType, types.FunctionType, type)):
            continue
        out[k] = _safe_repr(v)
        # Also expose 1-level attributes for simple data/user objects so `user.verified` diffs cleanly
        if hasattr(v, "__dict__") and not isinstance(v, (dict, list, tuple, set, str, bytes, int, float, bool)):
            for attr, aval in list(vars(v).items())[:12]:
                if not attr.startswith("_") and not callable(aval):
                    out[f"{k}.{attr}"] = _safe_repr(aval, max_len=80)
        elif isinstance(v, dict) and len(v) <= 12:
            for dk, dv in v.items():
                if isinstance(dk, str):
                    out[f"{k}[{dk!r}]"] = _safe_repr(dv, max_len=80)
    return out


class PythonTraceRecorder:
    """Context manager that records Python execution into a WhyBranch JSONL file."""

    def __init__(
        self,
        output_path: str | Path,
        *,
        include_roots: list[str] | None = None,
        max_steps: int = 50_000,
    ) -> None:
        self.output_path = Path(output_path)
        self.include_roots = [os.path.abspath(r) for r in (include_roots or [])]
        self.max_steps = max_steps
        self._fp: Any = None
        self._steps = 0
        self._depth = 0
        self._prev_trace: Any = None
        self._stdlib_dir = os.path.abspath(os.path.dirname(os.__file__))
        self._whybranch_dir = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))

    def _should_trace_file(self, filename: str) -> bool:
        if not filename or filename.startswith("<"):
            return False
        abs_f = os.path.abspath(filename)
        if abs_f.startswith(self._whybranch_dir) or abs_f.startswith(self._stdlib_dir):
            return False
        if "site-packages" in abs_f:
            return False
        if self.include_roots:
            return any(abs_f.startswith(root) for root in self.include_roots)
        return True

    def _trace_fn(self, frame: types.FrameType, event: str, arg: Any) -> Any:
        if self._steps >= self.max_steps:
            return None
        filename = frame.f_code.co_filename
        if not self._should_trace_file(filename):
            return None

        if event == "call":
            self._depth += 1
            rec = {
                "event": "call",
                "file": filename,
                "line": frame.f_lineno,
                "func": frame.f_code.co_name,
                "code": linecache.getline(filename, frame.f_lineno).strip(),
                "locals": _snapshot_locals(frame),
                "depth": self._depth,
            }
            self._write(rec)
            return self._trace_fn

        if event == "line":
            rec = {
                "event": "line",
                "file": filename,
                "line": frame.f_lineno,
                "func": frame.f_code.co_name,
                "code": linecache.getline(filename, frame.f_lineno).strip(),
                "locals": _snapshot_locals(frame),
                "depth": self._depth,
            }
            self._write(rec)
            return self._trace_fn

        if event == "return":
            rec = {
                "event": "return",
                "file": filename,
                "line": frame.f_lineno,
                "func": frame.f_code.co_name,
                "code": f"return {_safe_repr(arg)}",
                "locals": _snapshot_locals(frame),
                "return_value": _safe_repr(arg),
                "depth": self._depth,
            }
            self._write(rec)
            self._depth = max(0, self._depth - 1)
            return None

        return self._trace_fn

    def _write(self, obj: dict[str, Any]) -> None:
        if self._fp is not None:
            self._fp.write(json.dumps(obj, ensure_ascii=False) + "\n")
            self._steps += 1

    def __enter__(self) -> PythonTraceRecorder:
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        self._fp = self.output_path.open("w", encoding="utf-8")
        self._fp.write(json.dumps({"type": "header", "arch": "python", "format": "jsonl"}) + "\n")
        self._prev_trace = sys.gettrace()
        sys.settrace(self._trace_fn)
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        sys.settrace(self._prev_trace)
        if self._fp is not None:
            self._fp.close()
            self._fp = None

    @property
    def steps_recorded(self) -> int:
        return self._steps


def record_python_script(
    script_path: str | Path,
    script_args: list[str],
    output_path: str | Path,
    *,
    max_steps: int = 50_000,
) -> int:
    """Execute a Python script under WhyBranch tracing in a fresh subprocess.

    Returns the subprocess exit code.
    """
    import subprocess

    script_abs = str(Path(script_path).resolve())
    out_abs = str(Path(output_path).resolve())
    src_root = str(Path(__file__).resolve().parents[2])

    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_root}{os.pathsep}{existing_pp}" if existing_pp else src_root

    cmd = [
        sys.executable,
        "-m",
        "whybranch.recorders.python_tracer",
        "--out",
        out_abs,
        "--max-steps",
        str(max_steps),
        "--",
        script_abs,
        *script_args,
    ]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    return proc.returncode


def _runner_main() -> int:
    """Internal subprocess entry point for clean isolated script recording."""
    import argparse

    parser = argparse.ArgumentParser(prog="whybranch-py-tracer")
    parser.add_argument("--out", required=True)
    parser.add_argument("--max-steps", type=int, default=50_000)
    parser.add_argument("target", nargs=argparse.REMAINDER)
    ns = parser.parse_args()

    target = ns.target
    if target and target[0] == "--":
        target = target[1:]
    if not target:
        print("No target script specified.", file=sys.stderr)
        return 2

    script_path = os.path.abspath(target[0])
    script_dir = os.path.dirname(script_path)
    sys.argv = [script_path, *target[1:]]
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)

    with PythonTraceRecorder(ns.out, include_roots=[script_dir], max_steps=ns.max_steps):
        try:
            runpy.run_path(script_path, run_name="__main__")
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
            return code
    return 0


if __name__ == "__main__":
    sys.exit(_runner_main())
