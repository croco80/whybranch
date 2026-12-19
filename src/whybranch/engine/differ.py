"""Main differential execution analysis orchestrator."""

from __future__ import annotations

import math
import time
from collections import Counter

from whybranch.disasm import is_call_instruction, is_conditional_branch, is_return_instruction
from whybranch.engine.aligner import align_keys
from whybranch.engine.loop_fold import FoldedUnit, fold_loops
from whybranch.engine.rebase import rebase_traces
from whybranch.engine.slicer import (
    backslice_causal_chain,
    compute_state_deltas,
    find_condition_pair,
    infer_outcomes,
    synthesize_explanation,
)
from whybranch.models import (
    CallTreeDiff,
    DiffOptions,
    DiffResult,
    Divergence,
    Trace,
    TraceEvent,
)

_NOISE_FUNC_HINTS = (
    "malloc", "free", "calloc", "realloc", "heapalloc", "heapfree",
    "rtlallocateheap", "rtlfreeheap", "memcpy", "memset", "strlen",
    "operator new", "operator delete", "__alloc", "_int_malloc",
    "log_", "logger", "trace_", "clock_gettime", "queryperformancecounter",
)


def _filter_events(
    trace: Trace,
    *,
    thread_id: int | None,
    ignore_modules: list[str],
    ignore_funcs: list[str],
    anchor: str,
) -> list[TraceEvent]:
    events = trace.events
    if thread_id is not None:
        events = [e for e in events if e.thread_id == thread_id]

    if ignore_modules:
        ign_m = {m.lower() for m in ignore_modules}
        events = [e for e in events if e.module.lower() not in ign_m]

    if ignore_funcs:
        ign_f = [f.lower() for f in ignore_funcs]
        events = [
            e for e in events
            if not any(f in e.base_func_name().lower() for f in ign_f)
        ]

    if anchor:
        anc_l = anchor.lower().strip()
        start_idx = -1
        for i, ev in enumerate(events):
            if (
                anc_l in ev.symbol.lower()
                or anc_l in ev.func.lower()
                or anc_l == f"0x{ev.address:x}"
                or (ev.offset is not None and anc_l in f"{ev.module.lower()}+0x{ev.offset:x}")
            ):
                start_idx = i
                break
        if start_idx != -1:
            events = events[start_idx:]

    return events


def _compute_call_tree_diff(events_a: list[TraceEvent], events_b: list[TraceEvent]) -> CallTreeDiff:
    """Compare entered functions and return values between Trace A and Trace B."""
    calls_a: Counter[str] = Counter()
    calls_b: Counter[str] = Counter()
    rets_a: dict[str, list[str]] = {}
    rets_b: dict[str, list[str]] = {}

    def scan(events: list[TraceEvent], counts: Counter[str], rets: dict[str, list[str]]) -> None:
        prev_fn = ""
        for ev in events:
            fn = ev.base_func_name()
            if ev.event_kind == "call" and fn:
                counts[fn] += 1
            elif ev.event_kind == "return" and fn:
                if ev.return_value is not None:
                    rets.setdefault(fn, []).append(ev.return_value)
            elif fn and fn != prev_fn:
                counts[fn] += 1
            elif is_call_instruction(ev.mnemonic) and ev.operands:
                counts[ev.operands] += 1
            elif is_return_instruction(ev.mnemonic) and fn:
                rv = ev.regs.get("rax", ev.regs.get("eax", ev.regs.get("x0")))
                if rv is not None:
                    rets.setdefault(fn, []).append(f"0x{rv:x}")
            if fn:
                prev_fn = fn

    scan(events_a, calls_a, rets_a)
    scan(events_b, calls_b, rets_b)

    only_a = [{"function": f, "calls_a": c} for f, c in calls_a.most_common() if f not in calls_b]
    only_b = [{"function": f, "calls_b": c} for f, c in calls_b.most_common() if f not in calls_a]
    count_diffs = [
        {"function": f, "calls_a": calls_a[f], "calls_b": calls_b[f]}
        for f in sorted(set(calls_a.keys()) & set(calls_b.keys()))
        if calls_a[f] != calls_b[f]
    ]
    return_diffs = []
    for f in sorted(set(rets_a.keys()) & set(rets_b.keys())):
        if rets_a[f] != rets_b[f]:
            return_diffs.append(
                {
                    "function": f,
                    "returns_a": rets_a[f][:5],
                    "returns_b": rets_b[f][:5],
                }
            )
    return CallTreeDiff(
        only_in_a=only_a[:30],
        only_in_b=only_b[:30],
        count_diffs=count_diffs[:30],
        return_diffs=return_diffs[:30],
    )


def _is_noise_func(fn: str) -> bool:
    fn_l = fn.lower()
    return any(h in fn_l for h in _NOISE_FUNC_HINTS)


def _score_divergence(
    *,
    kind: str,
    reconverged: bool,
    div_steps_a: int,
    div_steps_b: int,
    fork_ev: TraceEvent | None,
    has_cond: bool,
    has_relevant_delta: bool,
    is_first_real_branch: bool = False,
    flips_func_return: bool = False,
) -> float:
    score = 20.0
    if kind == "loop_variance":
        return max(5.0, min(30.0, 12.0 + math.log2(1 + abs(div_steps_a - div_steps_b)) * 3.0))

    if not reconverged:
        score += 36.0
    else:
        score += min(24.0, math.log2(1 + max(div_steps_a, div_steps_b)) * 4.0)

    if fork_ev is not None:
        is_noise = reconverged and _is_noise_func(fork_ev.base_func_name())
        if is_conditional_branch(fork_ev.mnemonic, fork_ev.disasm):
            score += 14.0
        if has_cond:
            score += 8.0
        if has_relevant_delta:
            score += 10.0

        # Root-cause precedence: the earliest non-noise branch (especially one that
        # flips its enclosing function's return value) is usually the true cause,
        # whereas later branches checking `ok`/`retval` are downstream cascades!
        if not is_noise and is_first_real_branch:
            score += 18.0
        if not is_noise and flips_func_return:
            score += 14.0

        # Penalize tiny noise bubbles inside allocators/loggers
        if reconverged and max(div_steps_a, div_steps_b) <= 6 and not flips_func_return:
            score -= 14.0
        if is_noise:
            score -= 30.0

    return max(1.0, min(100.0, score))


def _expand_aligned_pairs(
    units_a: list[FoldedUnit],
    units_b: list[FoldedUnit],
    events_a: list[TraceEvent],
    events_b: list[TraceEvent],
    a0: int,
    a1: int,
    b0: int,
    b1: int,
    limit: int = 120,
) -> list[tuple[TraceEvent, TraceEvent]]:
    """Expand the tail of an aligned region into individual (TraceEvent, TraceEvent) pairs."""
    pairs: list[tuple[TraceEvent, TraceEvent]] = []
    # Walk backwards from the end of the aligned chunk to grab the most recent `limit` pairs
    ua_i = a1 - 1
    ub_i = b1 - 1
    while ua_i >= a0 and ub_i >= b0 and len(pairs) < limit:
        ua = units_a[ua_i]
        ub = units_b[ub_i]
        if not ua.is_loop and not ub.is_loop:
            pairs.append((events_a[ua.start_idx], events_b[ub.start_idx]))
        else:
            # Expand the last iteration of both folded loops
            per = min(ua.period, ub.period)
            for k in range(per - 1, -1, -1):
                if len(pairs) >= limit:
                    break
                ia = ua.end_idx - per + k
                ib = ub.end_idx - per + k
                if ia >= ua.start_idx and ib >= ub.start_idx:
                    pairs.append((events_a[ia], events_b[ib]))
        ua_i -= 1
        ub_i -= 1
    pairs.reverse()
    return pairs


def diff_traces(trace_a: Trace, trace_b: Trace, options: DiffOptions | None = None) -> DiffResult:
    """Align two execution traces, strip identical code, and rank divergences."""
    t0 = time.perf_counter()
    opts = options or DiffOptions()

    # 1. ASLR Rebasing & Module Offset Resolution
    slide = rebase_traces(
        trace_a,
        trace_b,
        base_a=opts.base_a,
        base_b=opts.base_b,
        auto_rebase=opts.auto_rebase,
    )

    # 1b. Optional Symbol & Struct-Field Enrichment (after rebasing so RVAs resolve cleanly!)
    if opts.symbol_paths:
        from whybranch.symbols import enrich_trace_with_symbols, load_symbols

        sym_table = load_symbols(opts.symbol_paths)
        enrich_trace_with_symbols(trace_a, sym_table)
        enrich_trace_with_symbols(trace_b, sym_table)

    # 2. Thread, Module, Function & Anchor Filtering
    events_a = _filter_events(
        trace_a,
        thread_id=opts.thread_a,
        ignore_modules=opts.ignore_modules,
        ignore_funcs=opts.ignore_funcs,
        anchor=opts.anchor,
    )
    events_b = _filter_events(
        trace_b,
        thread_id=opts.thread_b,
        ignore_modules=opts.ignore_modules,
        ignore_funcs=opts.ignore_funcs,
        anchor=opts.anchor,
    )

    # 3. Loop Folding
    units_a, loops_a = fold_loops(events_a, enabled=opts.fold_loops)
    units_b, loops_b = fold_loops(events_b, enabled=opts.fold_loops)

    # 4. Hierarchical Alignment
    keys_a = [u.key for u in units_a]
    keys_b = [u.key for u in units_b]
    ops = align_keys(keys_a, keys_b)

    # 5. Pre-compute call-tree & return-value diffs so root-cause scorer knows which functions flipped return values
    call_tree = _compute_call_tree_diff(events_a, events_b)
    return_diff_funcs = {item["function"] for item in call_tree.return_diffs}

    # 6. Extract Divergences, Aligned History, and Compressed Timeline
    divergences: list[Divergence] = []
    timeline: list[dict[str, object]] = []
    aligned_steps = 0
    aligned_history: list[tuple[TraceEvent, TraceEvent]] = []
    div_id_counter = 1
    seen_real_branch = False

    for op_idx, op in enumerate(ops):
        if op.tag == "equal":
            steps_a = sum(units_a[i].span for i in range(op.a0, op.a1))
            steps_b = sum(units_b[j].span for j in range(op.b0, op.b1))
            aligned_steps += min(steps_a, steps_b)

            # Check for loop iteration count variances within equal folded-loop chunks
            for offset in range(op.a1 - op.a0):
                ua = units_a[op.a0 + offset]
                ub = units_b[op.b0 + offset]
                if ua.is_loop and ub.is_loop and ua.iterations != ub.iterations:
                    if opts.include_loop_variances:
                        ev_a = events_a[ua.start_idx]
                        ev_b = events_b[ub.start_idx]
                        # +1 accounts for the unfolded final iteration
                        la, lb = ua.iterations + 1, ub.iterations + 1
                        one, expl = synthesize_explanation(
                            kind="loop_variance",
                            label_a=opts.label_a,
                            label_b=opts.label_b,
                            fork_a=ev_a,
                            fork_b=ev_b,
                            cond_a=None,
                            next_a=None,
                            next_b=None,
                            outcome_a=f"{la} iterations",
                            outcome_b=f"{lb} iterations",
                            state_deltas=[],
                            causal_chain=[],
                            reconverged=True,
                            reconverge_loc=ev_a.display_address(),
                            div_steps_a=ua.span,
                            div_steps_b=ub.span,
                            loop_a=la,
                            loop_b=lb,
                        )
                        divergences.append(
                            Divergence(
                                id=div_id_counter,
                                kind="loop_variance",
                                score=_score_divergence(
                                    kind="loop_variance",
                                    reconverged=True,
                                    div_steps_a=ua.span,
                                    div_steps_b=ub.span,
                                    fork_ev=ev_a,
                                    has_cond=False,
                                    has_relevant_delta=False,
                                ),
                                fork_seq_a=ev_a.seq,
                                fork_seq_b=ev_b.seq,
                                fork_event_a=ev_a,
                                fork_event_b=ev_b,
                                outcome_a=f"{la}x",
                                outcome_b=f"{lb}x",
                                reconverged=True,
                                reconverge_seq_a=events_a[min(ua.end_idx, len(events_a) - 1)].seq,
                                reconverge_seq_b=events_b[min(ub.end_idx, len(events_b) - 1)].seq,
                                reconverge_location=ev_a.display_address(),
                                divergent_steps_a=ua.span,
                                divergent_steps_b=ub.span,
                                loop_iterations_a=la,
                                loop_iterations_b=lb,
                                one_liner=one,
                                explanation_lines=expl,
                            )
                        )
                        div_id_counter += 1

            # Update rolling aligned history for causal back-slicing
            chunk_pairs = _expand_aligned_pairs(
                units_a, units_b, events_a, events_b,
                op.a0, op.a1, op.b0, op.b1,
                limit=opts.backslice_window,
            )
            aligned_history = (aligned_history + chunk_pairs)[-opts.backslice_window :]

            start_ev = events_a[units_a[op.a0].start_idx]
            end_ev = events_a[units_a[op.a1 - 1].end_idx - 1]
            timeline.append({
                "kind": "aligned",
                "steps_a": steps_a,
                "steps_b": steps_b,
                "start": start_ev.display_address(),
                "end": end_ev.display_address(),
                "symbol": start_ev.base_func_name(),
            })
            continue

        # --- Non-equal chunk: control-flow divergence bubble! ---
        div_steps_a = sum(units_a[i].span for i in range(op.a0, op.a1))
        div_steps_b = sum(units_b[j].span for j in range(op.b0, op.b1))

        # Check if this is a leading unaligned preamble before the first aligned spine
        is_leading = (op_idx == 0) and (len(ops) > 1) and (ops[1].tag == "equal")
        if is_leading:
            timeline.append({
                "kind": "preamble",
                "steps_a": div_steps_a,
                "steps_b": div_steps_b,
                "start": events_a[units_a[op.a0].start_idx].display_address() if op.a1 > op.a0 else "",
            })
            continue

        fork_a = aligned_history[-1][0] if aligned_history else None
        fork_b = aligned_history[-1][1] if aligned_history else None

        next_a = events_a[units_a[op.a0].start_idx] if op.a0 < op.a1 else None
        next_b = events_b[units_b[op.b0].start_idx] if op.b0 < op.b1 else None

        # Check if execution reconverges in the next op
        reconverged = (op_idx + 1 < len(ops)) and (ops[op_idx + 1].tag == "equal")
        reconv_a = None
        reconv_b = None
        reconv_loc = ""
        if reconverged:
            next_eq = ops[op_idx + 1]
            re_a = events_a[units_a[next_eq.a0].start_idx]
            re_b = events_b[units_b[next_eq.b0].start_idx]
            reconv_a = re_a.seq
            reconv_b = re_b.seq
            reconv_loc = re_a.display_address()
            # If this was a delete/insert bubble, the next instruction on the skipped side is reconverge
            if next_a is None:
                next_a = re_a
            if next_b is None:
                next_b = re_b

        kind = "entry_mismatch" if fork_a is None else ("branch_divergence" if reconverged else "terminal_divergence")

        cond_a, cond_b = find_condition_pair(aligned_history, fork_a, fork_b)
        outcome_a, outcome_b = infer_outcomes(fork_a, fork_b, next_a, next_b)
        state_deltas = compute_state_deltas(fork_a, fork_b, cond_a, cond_b, trace_a.arch)
        causal_chain = backslice_causal_chain(
            aligned_history, fork_a, fork_b, cond_a, cond_b, state_deltas, trace_a.arch, window=opts.backslice_window
        )

        one_liner, explanation_lines = synthesize_explanation(
            kind=kind,
            label_a=opts.label_a,
            label_b=opts.label_b,
            fork_a=fork_a,
            fork_b=fork_b,
            cond_a=cond_a,
            next_a=next_a,
            next_b=next_b,
            outcome_a=outcome_a,
            outcome_b=outcome_b,
            state_deltas=state_deltas,
            causal_chain=causal_chain,
            reconverged=reconverged,
            reconverge_loc=reconv_loc,
            div_steps_a=div_steps_a,
            div_steps_b=div_steps_b,
        )

        # Preview slices for A and B paths
        ev_start_a = units_a[op.a0].start_idx if op.a0 < op.a1 else len(events_a)
        ev_end_a = units_a[op.a1 - 1].end_idx if op.a0 < op.a1 else ev_start_a
        ev_start_b = units_b[op.b0].start_idx if op.b0 < op.b1 else len(events_b)
        ev_end_b = units_b[op.b1 - 1].end_idx if op.b0 < op.b1 else ev_start_b

        path_a_preview = events_a[ev_start_a : min(ev_end_a, ev_start_a + opts.preview_after)]
        path_b_preview = events_b[ev_start_b : min(ev_end_b, ev_start_b + opts.preview_after)]

        is_noise_fork = fork_a is not None and reconverged and _is_noise_func(fork_a.base_func_name())
        is_cond_fork = fork_a is not None and is_conditional_branch(fork_a.mnemonic, fork_a.disasm)
        is_first_real = (not seen_real_branch) and is_cond_fork and (not is_noise_fork)
        if is_first_real:
            seen_real_branch = True
        flips_ret = fork_a is not None and fork_a.base_func_name() in return_diff_funcs

        score = _score_divergence(
            kind=kind,
            reconverged=reconverged,
            div_steps_a=div_steps_a,
            div_steps_b=div_steps_b,
            fork_ev=fork_a,
            has_cond=cond_a is not None,
            has_relevant_delta=any(d.relevant for d in state_deltas),
            is_first_real_branch=is_first_real,
            flips_func_return=flips_ret,
        )

        div_obj = Divergence(
            id=div_id_counter,
            kind=kind,
            score=score,
            fork_seq_a=fork_a.seq if fork_a else -1,
            fork_seq_b=fork_b.seq if fork_b else -1,
            fork_event_a=fork_a,
            fork_event_b=fork_b,
            condition_event_a=cond_a,
            condition_event_b=cond_b,
            next_event_a=next_a,
            next_event_b=next_b,
            outcome_a=outcome_a,
            outcome_b=outcome_b,
            reconverged=reconverged,
            reconverge_seq_a=reconv_a,
            reconverge_seq_b=reconv_b,
            reconverge_location=reconv_loc,
            divergent_steps_a=div_steps_a,
            divergent_steps_b=div_steps_b,
            state_deltas=state_deltas,
            causal_chain=causal_chain,
            context_before=aligned_history[-opts.context_before :],
            path_a_preview=path_a_preview,
            path_b_preview=path_b_preview,
            one_liner=one_liner,
            explanation_lines=explanation_lines,
        )
        divergences.append(div_obj)
        timeline.append({
            "kind": "divergence",
            "divergence_id": div_id_counter,
            "div_kind": kind,
            "score": round(score, 1),
            "steps_a": div_steps_a,
            "steps_b": div_steps_b,
            "location": fork_a.display_address() if fork_a else "",
            "one_liner": one_liner,
        })
        div_id_counter += 1

    # Rank divergences by impact score (highest first), preserving tie order chronologically
    divergences.sort(key=lambda d: (-d.score, d.fork_seq_a))
    # Reassign clean 1-based rank IDs and keep timeline references in sync
    id_remap = {d.id: new_id for new_id, d in enumerate(divergences[: opts.max_divergences], start=1)}
    divergences = divergences[: opts.max_divergences]
    for d in divergences:
        d.id = id_remap[d.id]
    for seg in timeline:
        if seg.get("kind") == "divergence":
            old_id = int(seg["divergence_id"])  # type: ignore[arg-type]
            if old_id in id_remap:
                seg["divergence_id"] = id_remap[old_id]

    total_a = len(events_a)
    total_b = len(events_b)
    denom = max(1, min(total_a, total_b))
    stripped_pct = min(100.0, (aligned_steps / denom) * 100.0)

    # Synthesize top-level 5-line Executive Summary
    if divergences:
        primary = divergences[0]
        exec_summary = list(primary.explanation_lines)
        if len(divergences) > 1:
            exec_summary.append(
                f"Note: {len(divergences) - 1} lower-impact secondary divergence(s) also detected "
                f"(stripped {stripped_pct:.1f}% identical execution across {total_a:,} vs {total_b:,} steps)."
            )
    else:
        exec_summary = [
            f"No control-flow divergences found — {opts.label_a} ({total_a:,} steps) and "
            f"{opts.label_b} ({total_b:,} steps) followed the exact same execution path."
        ]

    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    return DiffResult(
        trace_a_name=trace_a.name,
        trace_b_name=trace_b.name,
        label_a=opts.label_a,
        label_b=opts.label_b,
        arch=trace_a.arch,
        total_steps_a=total_a,
        total_steps_b=total_b,
        aligned_steps=aligned_steps,
        stripped_identical_pct=stripped_pct,
        aslr_slide=slide,
        loops_folded_a=loops_a,
        loops_folded_b=loops_b,
        divergences=divergences,
        call_tree_diff=call_tree,
        timeline=timeline,
        executive_summary=exec_summary,
        duration_ms=elapsed_ms,
    )
