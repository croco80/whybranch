"""Backward causal attribution & state diffing ('Why Did This Branch Go Differently?').

Given a divergence fork point and the aligned execution prefix before it:
  1. Identifies the condition-setting instruction (e.g., `cmp`, `test`, `if ...`).
  2. Extracts exact register, CPU flag, memory-operand, and source-local diffs.
  3. Walks backward through the aligned prefix to locate the earliest step where
     each relevant differing register, memory location, or variable first diverged.
  4. Synthesizes crisp human- and AI-readable explanation lines.
"""

from __future__ import annotations

from whybranch.disasm import (
    BRANCH_COND_DESC,
    canonical_reg,
    classify_branch_outcome,
    decode_rflags,
    extract_dest_register,
    extract_mem_expressions,
    extract_registers_from_operands,
    extract_source_identifiers,
    is_compare_or_test,
    is_conditional_branch,
)
from whybranch.models import CausalLink, StateDelta, TraceEvent

_IGNORE_REGS = frozenset({"rip", "eip", "pc", "rsp", "esp", "sp"})


def _fmt_reg(val: int) -> str:
    if val < 16:
        return f"0x{val:x} ({val})"
    return f"0x{val:x}"


def find_condition_pair(
    aligned_history: list[tuple[TraceEvent, TraceEvent]],
    fork_a: TraceEvent | None,
    fork_b: TraceEvent | None,
) -> tuple[TraceEvent | None, TraceEvent | None]:
    """Find the compare/test instruction immediately preceding a conditional branch."""
    if fork_a is None or fork_b is None:
        return None, None
    if fork_a.is_source:
        return fork_a, fork_b

    # If the fork itself is a combined compare-and-branch (ARM cbz/cbnz/tbz, RISC-V beq)
    if fork_a.mnemonic in ("cbz", "cbnz", "tbz", "tbnz", "beq", "bne", "blt", "bge"):
        return fork_a, fork_b

    if not is_conditional_branch(fork_a.mnemonic, fork_a.disasm):
        return None, None

    # Search backward up to 6 aligned steps for a strong compare (`cmp`, `test`, `ucomiss`) first
    window = aligned_history[-7:-1] if len(aligned_history) >= 2 else []
    for ea, eb in reversed(window):
        if is_compare_or_test(ea.mnemonic, strong_only=True):
            return ea, eb
    # Fall back to weaker flag-setting arithmetic (`sub`, `and`, `dec`, `or`)
    for ea, eb in reversed(window):
        if is_compare_or_test(ea.mnemonic, strong_only=False):
            return ea, eb
    return None, None


def compute_state_deltas(
    fork_a: TraceEvent | None,
    fork_b: TraceEvent | None,
    cond_a: TraceEvent | None,
    cond_b: TraceEvent | None,
    arch: str,
) -> list[StateDelta]:
    """Compute differing registers, CPU flags, memory operands, and local variables."""
    if fork_a is None or fork_b is None:
        return []

    deltas: list[StateDelta] = []
    ref_a = cond_a or fork_a
    ref_b = cond_b or fork_b

    # --- Source-level trace (Python, etc.) ---
    if fork_a.is_source:
        code_line = ref_a.display_text()
        mentioned = set(extract_source_identifiers(code_line))
        all_vars = sorted(set(ref_a.locals_state.keys()) | set(ref_b.locals_state.keys()))
        for var in all_vars:
            va = ref_a.locals_state.get(var, "<unset>")
            vb = ref_b.locals_state.get(var, "<unset>")
            if va != vb:
                is_rel = var in mentioned or any(m.startswith(f"{var}.") for m in mentioned)
                deltas.append(
                    StateDelta(
                        name=var,
                        kind="local",
                        value_a=va,
                        value_b=vb,
                        relevant=is_rel,
                    )
                )
        # Sort relevant variables first
        deltas.sort(key=lambda d: (not d.relevant, d.name))
        return deltas

    # --- Machine-code trace ---
    # 1. Separate direct value registers from memory-addressing base/index registers
    direct_rel_regs: set[str] = set()
    ptr_only_regs: set[str] = set()
    mem_exprs: list[str] = []
    for ev in (cond_a, fork_a):
        if ev is not None:
            exprs = extract_mem_expressions(ev.operands)
            mem_exprs.extend(exprs)
            stripped_ops = ev.operands
            for ex in exprs:
                stripped_ops = stripped_ops.replace(ex, " ")
            direct_rel_regs.update(extract_registers_from_operands(stripped_ops, arch))
            for ex in exprs:
                for r in extract_registers_from_operands(ex, arch):
                    if r not in direct_rel_regs:
                        ptr_only_regs.add(r)

    # 2. Memory reads at condition or fork instruction (highest signal!)
    reads_a = ref_a.mem_reads or fork_a.mem_reads
    reads_b = ref_b.mem_reads or fork_b.mem_reads
    has_mem_delta = False
    if reads_a or reads_b:
        max_len = max(len(reads_a), len(reads_b))
        for idx in range(max_len):
            ma = reads_a[idx] if idx < len(reads_a) else None
            mb = reads_b[idx] if idx < len(reads_b) else None
            va = ma.value if ma else "<none>"
            vb = mb.value if mb else "<none>"
            if va != vb:
                has_mem_delta = True
                expr = (
                    (ma.expr if ma and ma.expr else "")
                    or (mb.expr if mb and mb.expr else "")
                    or (mem_exprs[idx] if idx < len(mem_exprs) else f"mem[{idx}]")
                )
                deltas.append(
                    StateDelta(
                        name=expr,
                        kind="memory",
                        value_a=va,
                        value_b=vb,
                        address_a=f"0x{ma.address:x}" if ma and ma.address else "",
                        address_b=f"0x{mb.address:x}" if mb and mb.address else "",
                        relevant=True,
                    )
                )

    # 3. CPU flags diff at the branch instruction (where flags reflect the compare result)
    flag_priority = {"ZF": 0, "CF": 1, "SF": 2, "OF": 3}
    for flag_reg in ("rflags", "eflags", "flags"):
        if flag_reg in fork_a.regs and flag_reg in fork_b.regs:
            fa = decode_rflags(fork_a.regs[flag_reg])
            fb = decode_rflags(fork_b.regs[flag_reg])
            for fname in ("ZF", "CF", "SF", "OF"):
                if fa[fname] != fb[fname]:
                    deltas.append(
                        StateDelta(
                            name=fname,
                            kind="flag",
                            value_a=str(fa[fname]),
                            value_b=str(fb[fname]),
                            relevant=True,
                        )
                    )
            break

    # 4. General-purpose registers at condition (falling back to fork)
    all_regs = sorted((set(ref_a.regs.keys()) | set(ref_b.regs.keys())) - _IGNORE_REGS - {"rflags", "eflags", "flags"})
    for reg in all_regs:
        va = ref_a.regs.get(reg)
        vb = ref_b.regs.get(reg)
        if va is None or vb is None or va == vb:
            continue
        canon = canonical_reg(reg, arch)
        # If memory read already explains `[rcx+0x44]`, treat heap pointer `rcx` as secondary
        is_rel = (canon in direct_rel_regs or reg in direct_rel_regs) or (
            not has_mem_delta and (canon in ptr_only_regs or reg in ptr_only_regs)
        )
        deltas.append(
            StateDelta(
                name=reg,
                kind="register",
                value_a=_fmt_reg(va),
                value_b=_fmt_reg(vb),
                relevant=is_rel,
            )
        )

    # Prioritize: relevant memory -> relevant register -> flag (ZF first) -> other register
    kind_order = {"memory": 0, "register": 1, "flag": 2, "local": 0, "return": 3}
    deltas.sort(
        key=lambda d: (
            not d.relevant,
            kind_order.get(d.kind, 9),
            flag_priority.get(d.name, 9) if d.kind == "flag" else 0,
            d.name,
        )
    )
    return deltas


def backslice_causal_chain(
    aligned_history: list[tuple[TraceEvent, TraceEvent]],
    fork_a: TraceEvent | None,
    fork_b: TraceEvent | None,
    cond_a: TraceEvent | None,
    cond_b: TraceEvent | None,
    state_deltas: list[StateDelta],
    arch: str,
    window: int = 80,
) -> list[CausalLink]:
    """Walk backward in aligned_history to find where the diverging value originated."""
    if not aligned_history or fork_a is None or fork_b is None:
        return []

    chain: list[CausalLink] = []
    hist = aligned_history[-window:]
    n = len(hist)

    # --- Source-level back-slicing ---
    if fork_a.is_source:
        watched = [d.name for d in state_deltas if d.kind == "local" and d.relevant][:3]
        if not watched:
            watched = [d.name for d in state_deltas if d.kind == "local"][:2]

        for var in watched:
            first_diff_idx = -1
            for i in range(n - 1, -1, -1):
                ea, eb = hist[i]
                va = ea.locals_state.get(var)
                vb = eb.locals_state.get(var)
                if va == vb:
                    break
                first_diff_idx = i
            if first_diff_idx != -1:
                # The line immediately before first_diff_idx (when locals updated after executing line)
                # or first_diff_idx itself is where the variable diverged
                origin_idx = max(0, first_diff_idx - 1) if first_diff_idx > 0 else first_diff_idx
                oa, ob = hist[origin_idx]
                ea_val, eb_val = hist[first_diff_idx]
                chain.append(
                    CausalLink(
                        seq_a=oa.seq,
                        seq_b=ob.seq,
                        location=oa.display_address(),
                        instruction=oa.display_text(),
                        symbol=oa.base_func_name(),
                        variable=var,
                        value_a=ea_val.locals_state.get(var, "<unset>"),
                        value_b=eb_val.locals_state.get(var, "<unset>"),
                        role="first_diff",
                    )
                )
        return chain

    # --- Machine-code back-slicing ---
    # 1. Check if a differing memory read at condition had an earlier write or load in the trace
    mem_deltas = [d for d in state_deltas if d.kind == "memory"]
    for md in mem_deltas[:2]:
        addr_a = int(md.address_a, 16) if md.address_a else 0
        addr_b = int(md.address_b, 16) if md.address_b else 0
        found_mem_origin = False
        if addr_a or addr_b:
            for ea, eb in reversed(hist[:-1]):
                if cond_a is not None and ea.seq == cond_a.seq:
                    continue
                wa = next((w for w in ea.mem_writes if addr_a and w.address == addr_a), None)
                wb = next((w for w in eb.mem_writes if addr_b and w.address == addr_b), None)
                if wa or wb:
                    chain.append(
                        CausalLink(
                            seq_a=ea.seq,
                            seq_b=eb.seq,
                            location=ea.display_address(),
                            instruction=ea.display_text(),
                            symbol=ea.base_func_name(),
                            variable=md.name,
                            value_a=wa.value if wa else "<not written>",
                            value_b=wb.value if wb else "<not written>",
                            role="memory_write",
                        )
                    )
                    found_mem_origin = True
                    break
        if not found_mem_origin:
            for ea, eb in reversed(hist[:-1]):
                if cond_a is not None and ea.seq == cond_a.seq:
                    continue
                ra = next((r for r in ea.mem_reads if (addr_a and r.address == addr_a) or (r.expr and r.expr == md.name)), None)
                rb = next((r for r in eb.mem_reads if (addr_b and r.address == addr_b) or (r.expr and r.expr == md.name)), None)
                if ra and rb and ra.value != rb.value:
                    chain.append(
                        CausalLink(
                            seq_a=ea.seq,
                            seq_b=eb.seq,
                            location=ea.display_address(),
                            instruction=ea.display_text(),
                            symbol=ea.base_func_name(),
                            variable=md.name,
                            value_a=ra.value,
                            value_b=rb.value,
                            role="first_diff",
                        )
                    )
                    break

    # 2. Trace relevant differing registers backward to the earliest instruction where they diverged
    watched_regs = [d.name for d in state_deltas if d.kind == "register" and d.relevant][:2]
    if not watched_regs and not mem_deltas:
        watched_regs = [d.name for d in state_deltas if d.kind == "register"][:1]

    visited_regs: set[str] = set()
    hops = 0
    queue = list(watched_regs)

    while queue and hops < 3:
        reg = queue.pop(0)
        canon = canonical_reg(reg, arch)
        if canon in visited_regs:
            continue
        visited_regs.add(canon)
        hops += 1

        # Find earliest index in `hist` where reg differs continuously up to the condition
        end_idx = n - 1
        if cond_a is not None:
            for idx in range(n - 1, -1, -1):
                if hist[idx][0].seq == cond_a.seq:
                    end_idx = idx
                    break

        first_diff = -1
        for idx in range(end_idx, -1, -1):
            ea, eb = hist[idx]
            va = ea.regs.get(reg)
            vb = eb.regs.get(reg)
            if va is None or vb is None or va == vb:
                break
            first_diff = idx

        if first_diff != -1:
            # In many tracers, register snapshot reflects state BEFORE executing insn[i],
            # so if first_diff > 0 and insn[first_diff - 1] writes `reg`, attribute to first_diff - 1!
            origin_idx = first_diff
            if first_diff > 0:
                prev_ea = hist[first_diff - 1][0]
                dest = extract_dest_register(prev_ea.mnemonic, prev_ea.operands, arch)
                if dest == canon:
                    origin_idx = first_diff - 1

            oa, ob = hist[origin_idx]
            # Avoid blaming an unrelated prologue instruction (`push rbp`) for a pre-existing entry arg
            if origin_idx == 0 and extract_dest_register(oa.mnemonic, oa.operands, arch) != canon:
                role = "entry_state"
            else:
                role = "first_diff" if hops == 1 else "propagated"

            va_num = hist[first_diff][0].regs.get(reg, 0)
            vb_num = hist[first_diff][1].regs.get(reg, 0)
            chain.append(
                CausalLink(
                    seq_a=oa.seq,
                    seq_b=ob.seq,
                    location=oa.display_address(),
                    instruction=oa.display_text(),
                    symbol=oa.base_func_name(),
                    variable=reg,
                    value_a=_fmt_reg(va_num),
                    value_b=_fmt_reg(vb_num),
                    role=role,
                )
            )
            # Follow source register dependencies backward one hop
            src_regs = extract_registers_from_operands(oa.operands, arch)
            for sr in src_regs:
                if sr != canon and sr not in visited_regs and sr not in _IGNORE_REGS:
                    if oa.regs.get(sr) != ob.regs.get(sr):
                        queue.append(sr)

    # Order chronologically (earliest origin -> condition -> branch)
    chain.sort(key=lambda c: c.seq_a)

    if cond_a is not None and cond_b is not None and cond_a.seq != fork_a.seq:
        top_delta = state_deltas[0] if state_deltas else None
        chain.append(
            CausalLink(
                seq_a=cond_a.seq,
                seq_b=cond_b.seq,
                location=cond_a.display_address(),
                instruction=cond_a.display_text(),
                symbol=cond_a.base_func_name(),
                variable=top_delta.name if top_delta else "flags",
                value_a=top_delta.value_a if top_delta else "",
                value_b=top_delta.value_b if top_delta else "",
                role="condition",
            )
        )

    return chain


def synthesize_explanation(
    *,
    kind: str,
    label_a: str,
    label_b: str,
    fork_a: TraceEvent | None,
    fork_b: TraceEvent | None,
    cond_a: TraceEvent | None,
    next_a: TraceEvent | None,
    next_b: TraceEvent | None,
    outcome_a: str,
    outcome_b: str,
    state_deltas: list[StateDelta],
    causal_chain: list[CausalLink],
    reconverged: bool,
    reconverge_loc: str,
    div_steps_a: int,
    div_steps_b: int,
    loop_a: int = 0,
    loop_b: int = 0,
) -> tuple[str, list[str]]:
    """Build a crisp 1-liner and 4-to-5 line human/AI explanation for a divergence."""
    if kind == "loop_variance" and fork_a is not None:
        one = (
            f"Loop at {fork_a.display_address()} executed {loop_a}x in {label_a} "
            f"vs {loop_b}x in {label_b} before continuing."
        )
        return one, [one]

    if fork_a is None:
        loc_a = next_a.display_address() if next_a else "<end>"
        loc_b = next_b.display_address() if next_b else "<end>"
        one = f"Traces started at different locations: {label_a} at {loc_a} vs {label_b} at {loc_b}."
        return one, [one]

    # Pick the single most telling state delta for the headline
    primary_delta = state_deltas[0] if state_deltas else None
    val_clause_a = f" ({primary_delta.name}={primary_delta.value_a})" if primary_delta else ""
    val_clause_b = f" ({primary_delta.name}={primary_delta.value_b})" if primary_delta else ""

    # Determine headline anchor (prefer condition instruction if paired with branch)
    anchor_ev = cond_a if (cond_a is not None and not fork_a.is_source) else fork_a
    sym_suffix = f" in `{anchor_ev.base_func_name()}`" if anchor_ev.base_func_name() else ""

    if fork_a.is_source:
        act_a = outcome_a or (f"went to line {next_a.line}" if next_a else "exited")
        act_b = outcome_b or (f"went to line {next_b.line}" if next_b else "exited")
        one_liner = (
            f"At {fork_a.display_address()}: `{fork_a.display_text()}` — "
            f"{label_a} {act_a}{val_clause_a}, while {label_b} {act_b}{val_clause_b}."
        )
    elif cond_a is not None and cond_a.seq != fork_a.seq:
        act_a = outcome_a or "branched"
        act_b = outcome_b or "took alternate path"
        one_liner = (
            f"At {cond_a.display_address()}{sym_suffix}, `{cond_a.display_text()}` → "
            f"`{fork_a.display_text()}` {act_a} in {label_a}{val_clause_a} "
            f"but {act_b} in {label_b}{val_clause_b}."
        )
    else:
        act_a = outcome_a or (f"went to {next_a.display_address()}" if next_a else "stopped")
        act_b = outcome_b or (f"went to {next_b.display_address()}" if next_b else "stopped")
        one_liner = (
            f"At {fork_a.display_address()}{sym_suffix}, `{fork_a.display_text()}` "
            f"{act_a} in {label_a}{val_clause_a} but {act_b} in {label_b}{val_clause_b}."
        )

    lines = [f"Fork: {one_liner}"]

    # Line 2: Branch condition semantics + target destinations
    dest_a = (
        f"{next_a.display_address()} ({next_a.symbol or next_a.display_text()})"
        if next_a
        else "<trace ended>"
    )
    dest_b = (
        f"{next_b.display_address()} ({next_b.symbol or next_b.display_text()})"
        if next_b
        else "<trace ended>"
    )
    cond_desc = BRANCH_COND_DESC.get(fork_a.mnemonic.lower(), "")
    cond_tag = f" [checks: {cond_desc}]" if cond_desc else ""
    lines.append(f"Paths{cond_tag}: {label_a} → {dest_a}  |  {label_b} → {dest_b}")

    # Line 3: Top differing state values
    if state_deltas:
        top_parts = [
            f"{d.name}: {d.value_a} vs {d.value_b}"
            for d in state_deltas[:4]
        ]
        lines.append("State diff: " + " ; ".join(top_parts))

    # Line 4: Earliest causal origin (if back-slicer found one before the condition)
    origins = [c for c in causal_chain if c.role in ("first_diff", "memory_write")]
    if origins:
        o = origins[0]
        lines.append(
            f"Origin: `{o.variable}` first diverged at {o.location} (`{o.instruction}`): "
            f"{o.value_a} ({label_a}) vs {o.value_b} ({label_b})"
        )

    # Line 5: Impact / reconvergence
    if reconverged:
        lines.append(
            f"Impact: Reconverged at {reconverge_loc} after {div_steps_a} steps ({label_a}) "
            f"vs {div_steps_b} steps ({label_b})."
        )
    else:
        lines.append(
            f"Impact: TERMINAL divergence (never reconverged) — {div_steps_a} remaining steps in "
            f"{label_a} vs {div_steps_b} in {label_b}."
        )

    return one_liner, lines


def infer_outcomes(
    fork_a: TraceEvent | None,
    fork_b: TraceEvent | None,
    next_a: TraceEvent | None,
    next_b: TraceEvent | None,
) -> tuple[str, str]:
    """Compute crisp human-readable branch outcomes for Run A and Run B."""
    if fork_a is None or fork_b is None:
        return "", ""
    if fork_a.is_source:
        oa = f"went to line {next_a.line}" if next_a else "exited"
        ob = f"went to line {next_b.line}" if next_b else "exited"
        if next_a and next_b and next_a.file == fork_a.file and next_b.file == fork_b.file:
            if next_a.line == fork_a.line + 1 and next_b.line > next_a.line:
                oa = f"entered branch (line {next_a.line})"
                ob = f"skipped to line {next_b.line}"
            elif next_b.line == fork_b.line + 1 and next_a.line > next_b.line:
                oa = f"skipped to line {next_a.line}"
                ob = f"entered branch (line {next_b.line})"
        return oa, ob

    if is_conditional_branch(fork_a.mnemonic, fork_a.disasm):
        oa = (
            classify_branch_outcome(fork_a.address, fork_a.operands, fork_a.raw_bytes, next_a.address, fork_a.mnemonic)
            if next_a
            else "stopped"
        )
        ob = (
            classify_branch_outcome(fork_b.address, fork_b.operands, fork_b.raw_bytes, next_b.address, fork_b.mnemonic)
            if next_b
            else "stopped"
        )
        return oa, ob

    oa = f"→ {next_a.display_address()}" if next_a else "ended"
    ob = f"→ {next_b.display_address()}" if next_b else "ended"
    return oa, ob
