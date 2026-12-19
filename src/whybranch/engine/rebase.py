"""Address normalization, module+RVA mapping, and automatic ASLR slide detection."""

from __future__ import annotations

from collections import Counter

from whybranch.models import Trace, TraceEvent


def apply_module_offsets(trace: Trace, explicit_base: int | None = None) -> None:
    """Resolve event.module and event.offset from trace.modules or an explicit base address."""
    if trace.is_source_trace:
        return

    modules = sorted(trace.modules, key=lambda m: m.base)
    for ev in trace.events:
        if ev.address == 0:
            continue
        if explicit_base is not None and ev.address >= explicit_base:
            ev.offset = ev.address - explicit_base
            if not ev.module and modules:
                ev.module = modules[0].name
            elif not ev.module:
                ev.module = "image"
            continue

        if ev.offset is not None:
            continue

        # Match against known module ranges
        matched = False
        for mod in modules:
            if mod.contains(ev.address):
                ev.module = ev.module or mod.name
                ev.offset = ev.address - mod.base
                matched = True
                break
        if not matched and len(modules) == 1 and modules[0].size == 0 and ev.address >= modules[0].base:
            ev.module = ev.module or modules[0].name
            ev.offset = ev.address - modules[0].base


def _overlap_ratio(events_a: list[TraceEvent], events_b: list[TraceEvent], sample: int = 500) -> float:
    sa = {e.location_key() for e in events_a[:sample]}
    sb = {e.location_key() for e in events_b[:sample]}
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / min(len(sa), len(sb))


def detect_aslr_slide(trace_a: Trace, trace_b: Trace) -> int:
    """Detect page-aligned ASLR address slide (addr_B - addr_A) between two traces.

    Uses two complementary strategies:
      1. Exact disassembly/symbol matching (when disassembly or symbols are present).
      2. Relative IP-delta fingerprinting (ASLR-invariant even on stripped raw traces).

    Returns 0 if traces already align or no confident slide is found.
    """
    if trace_a.is_source_trace or trace_b.is_source_trace:
        return 0
    if not trace_a.events or not trace_b.events:
        return 0

    # If traces already share significant location keys, no slide adjustment needed
    if _overlap_ratio(trace_a.events, trace_b.events) >= 0.25:
        return 0

    votes: Counter[int] = Counter()
    sample_a = trace_a.events[:2000]
    sample_b = trace_b.events[:2000]

    # Strategy 1: Match by (symbol, disasm) or non-trivial disasm 2-grams
    sig_to_addrs_a: dict[tuple[str, str], list[int]] = {}
    for i in range(len(sample_a) - 1):
        ea, ea2 = sample_a[i], sample_a[i + 1]
        if ea.address == 0:
            continue
        if ea.disasm and ea2.disasm:
            sig = (ea.disasm, ea2.disasm)
            lst = sig_to_addrs_a.setdefault(sig, [])
            if len(lst) < 5:
                lst.append(ea.address)

    if sig_to_addrs_a:
        for i in range(len(sample_b) - 1):
            eb, eb2 = sample_b[i], sample_b[i + 1]
            if eb.address == 0:
                continue
            sig = (eb.disasm, eb2.disasm)
            if sig in sig_to_addrs_a:
                for addr_a in sig_to_addrs_a[sig]:
                    diff = eb.address - addr_a
                    if diff != 0 and (diff & 0xFFF) == 0:
                        votes[diff] += 2

    # Strategy 2: ASLR-invariant 4-step relative IP-delta fingerprints
    win = 4
    fp_to_addrs_a: dict[tuple[int, ...], list[int]] = {}
    for i in range(len(sample_a) - win):
        base = sample_a[i].address
        if base == 0:
            continue
        fp = tuple(sample_a[i + k + 1].address - sample_a[i + k].address for k in range(win))
        if all(d == 0 for d in fp):
            continue
        lst = fp_to_addrs_a.setdefault(fp, [])
        if len(lst) < 4:
            lst.append(base)

    for i in range(len(sample_b) - win):
        base_b = sample_b[i].address
        if base_b == 0:
            continue
        fp = tuple(sample_b[i + k + 1].address - sample_b[i + k].address for k in range(win))
        if fp in fp_to_addrs_a:
            for addr_a in fp_to_addrs_a[fp]:
                diff = base_b - addr_a
                if diff != 0 and (diff & 0xFFF) == 0:
                    votes[diff] += 1

    if not votes:
        return 0

    best_slide, count = votes.most_common(1)[0]
    if count >= 3:
        return best_slide
    return 0


def rebase_traces(
    trace_a: Trace,
    trace_b: Trace,
    *,
    base_a: int | None = None,
    base_b: int | None = None,
    auto_rebase: bool = True,
) -> int:
    """Normalize both traces to ASLR-independent offsets. Returns detected ASLR slide."""
    apply_module_offsets(trace_a, explicit_base=base_a)
    apply_module_offsets(trace_b, explicit_base=base_b)

    if not auto_rebase or trace_a.is_source_trace or trace_b.is_source_trace:
        return 0

    slide = detect_aslr_slide(trace_a, trace_b)
    if slide != 0:
        # Anchor offsets relative to minimum 64KB-aligned base in A (matches PE/ELF image base)
        addrs_a = [e.address for e in trace_a.events if e.address]
        min_base_a = (min(addrs_a) & ~0xFFFF) if addrs_a else 0
        default_mod = str(trace_a.metadata.get("target", "") or "image")
        for ev in trace_a.events:
            if ev.address and ev.offset is None:
                ev.offset = ev.address - min_base_a
                ev.module = ev.module or default_mod
        for ev in trace_b.events:
            if ev.address and ev.offset is None:
                ev.offset = (ev.address - slide) - min_base_a
                ev.module = ev.module or default_mod
    return slide
