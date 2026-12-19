"""Execution loop / cycle folding compressor.

Collapses repeating instruction or basic-block cycles (periods 1..max_period)
into canonical loop units so differing loop iteration counts (e.g., 47x vs 52x)
do not shatter trace alignment or hide the true control-flow divergence.

Crucially, when a loop executes `N >= 3` full repetitions, we fold the first
`N - 1` iterations and leave the final iteration unfolded at full instruction
resolution so that any differing loop-exit / break condition remains directly
inspectable!
"""

from __future__ import annotations

from dataclasses import dataclass

from whybranch.models import TraceEvent


@dataclass(slots=True)
class FoldedUnit:
    """Either a single instruction event or a compressed multi-iteration loop."""

    key: str  # Alignment key ("mod+0x2a10" or "LOOP(k1|k2|...)")
    start_idx: int  # Inclusive index in the filtered TraceEvent list
    end_idx: int  # Exclusive index in the filtered TraceEvent list
    is_loop: bool = False
    iterations: int = 1
    period: int = 1

    @property
    def span(self) -> int:
        return self.end_idx - self.start_idx


def fold_loops(
    events: list[TraceEvent],
    *,
    enabled: bool = True,
    max_period: int = 32,
) -> tuple[list[FoldedUnit], int]:
    """Compress repeating execution cycles into FoldedUnits.

    Returns (units, loops_folded_count).
    """
    n = len(events)
    if not enabled or n < 4:
        return [
            FoldedUnit(key=ev.location_key(), start_idx=i, end_idx=i + 1)
            for i, ev in enumerate(events)
        ], 0

    keys = [ev.location_key() for ev in events]
    units: list[FoldedUnit] = []
    loops_folded = 0
    i = 0

    while i < n:
        # Look for the smallest repeating period p in 1..max_period starting at i
        found_period = 0
        found_reps = 0
        limit_p = min(max_period, (n - i) // 3)

        if limit_p >= 1:
            k0 = keys[i]
            for p in range(1, limit_p + 1):
                if keys[i + p] != k0 or keys[i + 2 * p] != k0:
                    continue
                # Verify first 2 full cycles match
                match = True
                for off in range(1, p):
                    if keys[i + off] != keys[i + p + off]:
                        match = False
                        break
                if not match:
                    continue

                # Count total consecutive full repetitions
                reps = 2
                while i + (reps + 1) * p <= n:
                    ok = True
                    base = i + reps * p
                    for off in range(p):
                        if keys[i + off] != keys[base + off]:
                            ok = False
                            break
                    if not ok:
                        break
                    reps += 1

                if reps >= 3:
                    found_period = p
                    found_reps = reps
                    break

        if found_period > 0:
            # Fold (found_reps - 1) full iterations; leave final iteration unfolded
            # so any exit-branch divergence stays at full instruction resolution.
            folded_reps = found_reps - 1
            body_sig = "|".join(keys[i : i + found_period])
            end_i = i + folded_reps * found_period
            units.append(
                FoldedUnit(
                    key=f"LOOP({body_sig})",
                    start_idx=i,
                    end_idx=end_i,
                    is_loop=True,
                    iterations=folded_reps,
                    period=found_period,
                )
            )
            loops_folded += 1
            i = end_i
        else:
            units.append(FoldedUnit(key=keys[i], start_idx=i, end_idx=i + 1))
            i += 1

    return units, loops_folded
