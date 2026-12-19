"""Differential execution analysis engine."""

from whybranch.engine.consensus import ConsensusDivergence, ConsensusResult, StateInvariant, consensus_diff_traces
from whybranch.engine.differ import diff_traces

__all__ = [
    "ConsensusDivergence",
    "ConsensusResult",
    "StateInvariant",
    "consensus_diff_traces",
    "diff_traces",
]
