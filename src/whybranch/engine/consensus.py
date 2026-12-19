"""Multi-Run Consensus Differential Engine (N Failing Runs vs M Succeeding Runs).

Eliminates flaky, non-deterministic branches (timers, GC, PRNG, allocator jitter,
background polls) by:
  1. Measuring intra-group variance (Fail-vs-Fail and Success-vs-Success) to flag
     and filter out branches that vary even among same-outcome runs.
  2. Computing a cross-group consensus matrix across (Fail_i, Success_j) pairs to
     identify branches that consistently separate EVERY Fail run from EVERY Success run
     with disjoint register/memory/local invariants.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from whybranch.engine.differ import diff_traces
from whybranch.models import DiffOptions, DiffResult, Divergence, MemoryAccess, ModuleInfo, Trace, TraceEvent


@dataclass
class StateInvariant:
    """Aggregated value distribution of a register/memory/local across Fail vs Success runs."""

    name: str
    kind: str
    fail_values: list[str]
    ok_values: list[str]
    disjoint: bool  # True if fail_values and ok_values have ZERO overlap

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "fail_values": self.fail_values,
            "ok_values": self.ok_values,
            "disjoint": self.disjoint,
        }


@dataclass
class ConsensusDivergence:
    """A branch divergence aggregated across N Fail runs vs M Success runs."""

    id: int
    location: str
    symbol: str
    instruction: str
    condition_instruction: str
    consensus_score: float  # 0..100
    pairs_matched: int
    total_cross_pairs: int
    consistency_pct: float
    outcome_fail: list[str]
    outcome_ok: list[str]
    outcome_deterministic: bool
    flaky_in_fail: int
    flaky_in_ok: int
    is_flaky: bool
    state_invariants: list[StateInvariant]
    sample_divergence: Divergence
    one_liner: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "location": self.location,
            "symbol": self.symbol,
            "instruction": self.instruction,
            "condition_instruction": self.condition_instruction,
            "consensus_score": round(self.consensus_score, 1),
            "pairs_matched": self.pairs_matched,
            "total_cross_pairs": self.total_cross_pairs,
            "consistency_pct": round(self.consistency_pct, 1),
            "outcome_fail": self.outcome_fail,
            "outcome_ok": self.outcome_ok,
            "outcome_deterministic": self.outcome_deterministic,
            "flaky_in_fail": self.flaky_in_fail,
            "flaky_in_ok": self.flaky_in_ok,
            "is_flaky": self.is_flaky,
            "state_invariants": [si.to_dict() for si in self.state_invariants],
            "one_liner": self.one_liner,
            "sample": self.sample_divergence.to_dict(),
        }


@dataclass
class ConsensusResult:
    """Result of N-Fail vs M-Success consensus differential analysis."""

    fail_names: list[str]
    ok_names: list[str]
    arch: str
    total_cross_pairs: int
    intra_fail_pairs: int
    intra_ok_pairs: int
    consensus_divergences: list[ConsensusDivergence]
    eliminated_flaky: list[dict[str, Any]]
    executive_summary: list[str]
    representative_diff: DiffResult
    duration_ms: float = 0.0

    @property
    def primary(self) -> ConsensusDivergence | None:
        return self.consensus_divergences[0] if self.consensus_divergences else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": "consensus",
            "fail_traces": self.fail_names,
            "ok_traces": self.ok_names,
            "arch": self.arch,
            "stats": {
                "fail_count": len(self.fail_names),
                "ok_count": len(self.ok_names),
                "cross_pairs_analyzed": self.total_cross_pairs,
                "intra_fail_pairs": self.intra_fail_pairs,
                "intra_ok_pairs": self.intra_ok_pairs,
                "consensus_divergences": len(self.consensus_divergences),
                "flaky_branches_eliminated": len(self.eliminated_flaky),
                "duration_ms": round(self.duration_ms, 2),
            },
            "executive_summary": self.executive_summary,
            "consensus_divergences": [c.to_dict() for c in self.consensus_divergences],
            "eliminated_flaky": self.eliminated_flaky,
        }

    def to_studio_diff_result(self) -> DiffResult:
        """Build a DiffResult view ordered by consensus rank for Studio & HTML reports."""
        rep = self.representative_diff
        ordered_divs: list[Divergence] = []
        for idx, cd in enumerate(self.consensus_divergences, start=1):
            d = cd.sample_divergence
            d.id = idx
            d.score = cd.consensus_score
            d.one_liner = cd.one_liner
            ordered_divs.append(d)
        return DiffResult(
            trace_a_name=f"{len(self.fail_names)} Fail traces ({self.fail_names[0]}...)",
            trace_b_name=f"{len(self.ok_names)} Success traces ({self.ok_names[0]}...)",
            label_a=f"Fail Group (N={len(self.fail_names)})",
            label_b=f"Success Group (M={len(self.ok_names)})",
            arch=self.arch,
            total_steps_a=rep.total_steps_a,
            total_steps_b=rep.total_steps_b,
            aligned_steps=rep.aligned_steps,
            stripped_identical_pct=rep.stripped_identical_pct,
            aslr_slide=rep.aslr_slide,
            loops_folded_a=rep.loops_folded_a,
            loops_folded_b=rep.loops_folded_b,
            divergences=ordered_divs,
            call_tree_diff=rep.call_tree_diff,
            timeline=rep.timeline,
            executive_summary=self.executive_summary,
            duration_ms=self.duration_ms,
        )


def _clone_trace(tr: Trace) -> Trace:
    """Fast shallow-safe clone of a Trace so repeated pairwise rebasing never mutates originals."""
    cloned_events = [
        TraceEvent(
            seq=e.seq,
            address=e.address,
            module=e.module,
            offset=e.offset,
            symbol=e.symbol,
            mnemonic=e.mnemonic,
            operands=e.operands,
            disasm=e.disasm,
            raw_bytes=e.raw_bytes,
            regs=dict(e.regs),
            mem_reads=[MemoryAccess(m.address, m.value, m.size, m.access, m.expr) for m in e.mem_reads],
            mem_writes=[MemoryAccess(m.address, m.value, m.size, m.access, m.expr) for m in e.mem_writes],
            file=e.file,
            line=e.line,
            func=e.func,
            locals_state=dict(e.locals_state),
            event_kind=e.event_kind,
            return_value=e.return_value,
            thread_id=e.thread_id,
            call_depth=e.call_depth,
        )
        for e in tr.events
    ]
    cloned_mods = [ModuleInfo(m.name, m.base, m.size, m.path) for m in tr.modules]
    return Trace(
        name=tr.name,
        path=tr.path,
        format=tr.format,
        arch=tr.arch,
        modules=cloned_mods,
        events=cloned_events,
        metadata=dict(tr.metadata),
    )


def _div_canonical_key(div: Divergence) -> str:
    ev = div.fork_event_a
    if ev is None:
        return "entry"
    # Prefer normalized offset/source key, or symbol+disasm when base addresses shift independently
    if ev.is_source:
        return ev.location_key()
    if ev.symbol:
        return f"sym:{ev.symbol.lower()}|{ev.mnemonic}"
    if ev.module and ev.offset is not None:
        return f"{ev.module.lower()}+0x{ev.offset:x}"
    return ev.location_key()


def consensus_diff_traces(
    fail_traces: list[Trace],
    ok_traces: list[Trace],
    options: DiffOptions | None = None,
    *,
    max_cross_pairs: int = 16,
) -> ConsensusResult:
    """Compare N failing traces against M succeeding traces to isolate deterministic root causes."""
    if not fail_traces or not ok_traces:
        raise ValueError("consensus_diff_traces requires at least 1 failing trace and 1 succeeding trace.")

    t0 = time.perf_counter()
    opts = options or DiffOptions()

    # 1. Intra-group flaky detection (Fail-vs-Fail and Success-vs-Success)
    flaky_fail: dict[str, int] = {}
    flaky_ok: dict[str, int] = {}
    flaky_meta: dict[str, dict[str, str]] = {}

    intra_fail_pairs = 0
    for i in range(1, len(fail_traces)):
        intra_fail_pairs += 1
        res = diff_traces(_clone_trace(fail_traces[0]), _clone_trace(fail_traces[i]), opts)
        for d in res.divergences:
            k = _div_canonical_key(d)
            flaky_fail[k] = flaky_fail.get(k, 0) + 1
            if k not in flaky_meta and d.fork_event_a is not None:
                flaky_meta[k] = {
                    "location": d.fork_event_a.display_address(),
                    "symbol": d.fork_event_a.base_func_name(),
                    "instruction": d.fork_event_a.display_text(),
                }

    intra_ok_pairs = 0
    for j in range(1, len(ok_traces)):
        intra_ok_pairs += 1
        res = diff_traces(_clone_trace(ok_traces[0]), _clone_trace(ok_traces[j]), opts)
        for d in res.divergences:
            k = _div_canonical_key(d)
            flaky_ok[k] = flaky_ok.get(k, 0) + 1
            if k not in flaky_meta and d.fork_event_a is not None:
                flaky_meta[k] = {
                    "location": d.fork_event_a.display_address(),
                    "symbol": d.fork_event_a.base_func_name(),
                    "instruction": d.fork_event_a.display_text(),
                }

    # 2. Cross-group pairwise diffs (Fail_i vs Success_j)
    pairs: list[tuple[int, int]] = []
    for i in range(len(fail_traces)):
        for j in range(len(ok_traces)):
            pairs.append((i, j))
    if len(pairs) > max_cross_pairs:
        step = max(1, len(pairs) // max_cross_pairs)
        pairs = pairs[::step][:max_cross_pairs]

    agg: dict[str, dict[str, Any]] = {}
    representative: DiffResult | None = None

    for fi, oj in pairs:
        res = diff_traces(_clone_trace(fail_traces[fi]), _clone_trace(ok_traces[oj]), opts)
        if representative is None:
            representative = res
        seen_in_pair: set[str] = set()
        for d in res.divergences:
            k = _div_canonical_key(d)
            if k in seen_in_pair:
                continue
            seen_in_pair.add(k)
            bucket = agg.get(k)
            if bucket is None:
                bucket = {
                    "count": 0,
                    "scores": [],
                    "outcomes_a": set(),
                    "outcomes_b": set(),
                    "states": {},  # (name, kind) -> {"a": set, "b": set, "rel": bool}
                    "sample": d,
                }
                agg[k] = bucket
            bucket["count"] += 1
            bucket["scores"].append(d.score)
            if d.outcome_a:
                bucket["outcomes_a"].add(d.outcome_a)
            if d.outcome_b:
                bucket["outcomes_b"].add(d.outcome_b)
            for sd in d.state_deltas[:8]:
                sk = (sd.name, sd.kind)
                sb = bucket["states"].setdefault(sk, {"a": set(), "b": set(), "rel": sd.relevant})
                sb["a"].add(sd.value_a)
                sb["b"].add(sd.value_b)
                sb["rel"] = sb["rel"] or sd.relevant

    assert representative is not None
    total_pairs = len(pairs)

    consensus_list: list[ConsensusDivergence] = []
    eliminated_flaky: list[dict[str, Any]] = []

    for k, b in agg.items():
        ff = flaky_fail.get(k, 0)
        fo = flaky_ok.get(k, 0)
        is_flaky = (ff > 0) or (fo > 0)
        sample: Divergence = b["sample"]
        fork_ev = sample.fork_event_a
        cond_ev = sample.condition_event_a

        consistency_pct = (b["count"] / total_pairs) * 100.0
        out_a = sorted(b["outcomes_a"])
        out_b = sorted(b["outcomes_b"])
        outcome_det = len(out_a) == 1 and len(out_b) == 1 and out_a != out_b

        invariants: list[StateInvariant] = []
        for (sname, skind), sdata in b["states"].items():
            if not sdata["rel"] and len(invariants) >= 6:
                continue
            fa_vals = sorted(sdata["a"])
            ok_vals = sorted(sdata["b"])
            disjoint = len(sdata["a"] & sdata["b"]) == 0
            invariants.append(
                StateInvariant(
                    name=sname,
                    kind=skind,
                    fail_values=fa_vals,
                    ok_values=ok_vals,
                    disjoint=disjoint,
                )
            )
        invariants.sort(key=lambda x: (not x.disjoint, x.kind != "memory", x.name))

        has_disjoint_inv = any(inv.disjoint for inv in invariants)
        avg_score = sum(b["scores"]) / max(1, len(b["scores"]))
        c_score = (avg_score * 0.50) + (consistency_pct * 0.30)
        if outcome_det:
            c_score += 12.0
        if has_disjoint_inv:
            c_score += 12.0
        if is_flaky:
            c_score -= 60.0
        c_score = max(1.0, min(100.0, c_score))

        loc_str = fork_ev.display_address() if fork_ev else "entry"
        sym_str = fork_ev.base_func_name() if fork_ev else ""
        insn_str = fork_ev.display_text() if fork_ev else ""
        cond_str = cond_ev.display_text() if cond_ev else ""

        if is_flaky:
            eliminated_flaky.append({
                "location": loc_str,
                "symbol": sym_str,
                "instruction": insn_str,
                "flaky_in_fail_pairs": ff,
                "flaky_in_ok_pairs": fo,
                "cross_pairs_seen": b["count"],
                "reason": "Varied non-deterministically within same-outcome runs",
            })
            continue

        top_inv = next((inv for inv in invariants if inv.disjoint), None)
        inv_clause = ""
        if top_inv is not None:
            inv_clause = (
                f" — `{top_inv.name}` ALWAYS {{{', '.join(top_inv.fail_values)}}} in Fail "
                f"vs {{{', '.join(top_inv.ok_values)}}} in Success"
            )
        cond_prefix = f"`{cond_str}` → " if (cond_str and cond_str != insn_str) else ""
        sym_tag = f" in `{sym_str}`" if sym_str else ""
        one = (
            f"[{b['count']}/{total_pairs} pairs = {consistency_pct:.0f}% consensus] "
            f"At {loc_str}{sym_tag}, {cond_prefix}`{insn_str}` "
            f"({', '.join(out_a) or 'path A'} in Fail vs {', '.join(out_b) or 'path B'} in Success){inv_clause}."
        )

        consensus_list.append(
            ConsensusDivergence(
                id=0,
                location=loc_str,
                symbol=sym_str,
                instruction=insn_str,
                condition_instruction=cond_str,
                consensus_score=c_score,
                pairs_matched=b["count"],
                total_cross_pairs=total_pairs,
                consistency_pct=consistency_pct,
                outcome_fail=out_a,
                outcome_ok=out_b,
                outcome_deterministic=outcome_det,
                flaky_in_fail=ff,
                flaky_in_ok=fo,
                is_flaky=False,
                state_invariants=invariants,
                sample_divergence=sample,
                one_liner=one,
            )
        )

    # Also record intra-group flaky branches that never even showed up in cross-pairs
    for k, meta in flaky_meta.items():
        if k not in agg:
            eliminated_flaky.append({
                "location": meta["location"],
                "symbol": meta["symbol"],
                "instruction": meta["instruction"],
                "flaky_in_fail_pairs": flaky_fail.get(k, 0),
                "flaky_in_ok_pairs": flaky_ok.get(k, 0),
                "cross_pairs_seen": 0,
                "reason": "Intra-group non-deterministic jitter",
            })

    consensus_list.sort(key=lambda c: (-c.consensus_score, -c.pairs_matched, c.sample_divergence.fork_seq_a))
    for idx, cd in enumerate(consensus_list, start=1):
        cd.id = idx

    # Build 5-line Executive Summary
    summary: list[str] = []
    if consensus_list:
        top = consensus_list[0]
        summary.append(f"Root Cause: {top.one_liner}")
        if top.state_invariants:
            inv_parts = [
                f"{si.name}: Fail={{{', '.join(si.fail_values)}}} vs OK={{{', '.join(si.ok_values)}}}"
                + (" [100% disjoint]" if si.disjoint else "")
                for si in top.state_invariants[:3]
            ]
            summary.append("Invariants: " + " ; ".join(inv_parts))
        origins = [c for c in top.sample_divergence.causal_chain if c.role in ("first_diff", "memory_write")]
        if origins:
            o = origins[0]
            summary.append(
                f"Origin: `{o.variable}` first diverged at {o.location} (`{o.instruction}`): "
                f"{o.value_a} (Fail) vs {o.value_b} (Success)"
            )
    else:
        summary.append("No consistent deterministic divergence separated all Fail runs from all Success runs.")

    if eliminated_flaky:
        flaky_names = [f["symbol"] or f["location"] for f in eliminated_flaky[:5]]
        summary.append(
            f"Noise Filtered: Eliminated {len(eliminated_flaky)} flaky/non-deterministic branch(es) "
            f"({', '.join(flaky_names)}) that varied even within same-outcome runs."
        )
    summary.append(
        f"Coverage: Analyzed {len(fail_traces)} Fail × {len(ok_traces)} Success traces "
        f"({total_pairs} cross-pairs, {intra_fail_pairs + intra_ok_pairs} intra-group stability checks)."
    )

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return ConsensusResult(
        fail_names=[t.name for t in fail_traces],
        ok_names=[t.name for t in ok_traces],
        arch=representative.arch,
        total_cross_pairs=total_pairs,
        intra_fail_pairs=intra_fail_pairs,
        intra_ok_pairs=intra_ok_pairs,
        consensus_divergences=consensus_list[: opts.max_divergences],
        eliminated_flaky=eliminated_flaky,
        executive_summary=summary,
        representative_diff=representative,
        duration_ms=elapsed_ms,
    )
