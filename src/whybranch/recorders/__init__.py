"""Trace recorders (live Python tracer, unified capture wrapper, and debugger exporter templates)."""

from whybranch.recorders.capture import (
    CAPTURE_BACKENDS,
    CapturePlan,
    build_capture_plan,
    capture_and_diff,
    detect_available_backends,
)
from whybranch.recorders.python_tracer import PythonTraceRecorder, record_python_script
from whybranch.recorders.templates import SUPPORTED_RECORDERS, generate_recorder_script

__all__ = [
    "CAPTURE_BACKENDS",
    "CapturePlan",
    "PythonTraceRecorder",
    "SUPPORTED_RECORDERS",
    "build_capture_plan",
    "capture_and_diff",
    "detect_available_backends",
    "generate_recorder_script",
    "record_python_script",
]
