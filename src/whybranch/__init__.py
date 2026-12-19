"""WhyBranch — Differential Execution Tracer ('Why Did This Happen?').

Aligns two execution traces (Trace A vs Trace B), strips identical execution,
and pinpoints the exact branch instruction, memory/register state, and causal
origin where execution diverged.
"""

from __future__ import annotations

__version__ = "0.1.0"

from whybranch.models import (
    CausalLink,
    DiffOptions,
    DiffResult,
    Divergence,
    MemoryAccess,
    ModuleInfo,
    StateDelta,
    Trace,
    TraceEvent,
)
from whybranch.parsers import load_trace
from whybranch.engine.differ import diff_traces
from whybranch.engine.consensus import ConsensusDivergence, ConsensusResult, StateInvariant, consensus_diff_traces
from whybranch.symbols import SymbolEntry, SymbolTable, enrich_trace_with_symbols, load_symbols

__all__ = [
    "__version__",
    "CausalLink",
    "ConsensusDivergence",
    "ConsensusResult",
    "DiffOptions",
    "DiffResult",
    "Divergence",
    "MemoryAccess",
    "ModuleInfo",
    "StateDelta",
    "StateInvariant",
    "SymbolEntry",
    "SymbolTable",
    "Trace",
    "TraceEvent",
    "consensus_diff_traces",
    "diff_traces",
    "enrich_trace_with_symbols",
    "load_symbols",
    "load_trace",
]
