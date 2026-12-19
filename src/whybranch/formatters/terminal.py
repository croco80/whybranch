"""Output formatters: ANSI pretty terminal, concise AI 5-line diff, Markdown, and JSON."""

from __future__ import annotations

import json
import os
import sys

from whybranch.models import CallTreeDiff, DiffResult, Divergence


class _Palette:
    def __init__(self, use_color: bool) -> None:
        self.on = use_color

    def _c(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.on else text

    def bold(self, s: str) -> str:
        return self._c("1", s)

    def dim(self, s: str) -> str:
        return self._c("2", s)

    def red(self, s: str) -> str:
        return self._c("31", s)

    def green(self, s: str) -> str:
        return self._c("32", s)

    def yellow(self, s: str) -> str:
        return self._c("33", s)

    def cyan(self, s: str) -> str:
        return self._c("36", s)

    def magenta(self, s: str) -> str:
        return self._c("35", s)

    def bold_cyan(self, s: str) -> str:
        return self._c("1;36", s)

    def bold_yellow(self, s: str) -> str:
        return self._c("1;33", s)

    def bold_red(self, s: str) -> str:
        return self._c("1;31", s)

    def bold_green(self, s: str) -> str:
        return self._c("1;32", s)


def should_use_color(force_no_color: bool = False) -> bool:
    if force_no_color or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def format_ai(result: DiffResult) -> str:
    """Ultra-concise, token-efficient 5-line AI & engineer diagnosis."""
    lines: list[str] = []
    lines.append(
        f"[WhyBranch] {result.label_a} ({result.total_steps_a:,} steps) vs "
        f"{result.label_b} ({result.total_steps_b:,} steps) | "
        f"stripped {result.stripped_identical_pct:.1f}% identical execution"
        + (f" | ASLR slide {hex(result.aslr_slide)}" if result.aslr_slide else "")
    )
    for line in result.executive_summary:
        lines.append(f"  {line}")
    return "\n".join(lines)


def format_pretty(result: DiffResult, *, use_color: bool = True, verbose: bool = False) -> str:
    """Rich colorized terminal output for interactive engineering use."""
    p = _Palette(use_color)
    out: list[str] = []

    bar = "─" * 78
    out.append(p.bold_cyan("WhyBranch — Differential Execution Analysis"))
    out.append(p.dim(bar))
    out.append(
        f"  {p.red('A')} {p.bold(result.label_a)}: {result.trace_a_name} "
        f"({result.total_steps_a:,} steps)"
    )
    out.append(
        f"  {p.green('B')} {p.bold(result.label_b)}: {result.trace_b_name} "
        f"({result.total_steps_b:,} steps)"
    )

    stats = [
        f"arch={result.arch}",
        f"stripped={result.stripped_identical_pct:.1f}% identical",
        f"divergences={len(result.divergences)}",
        f"time={result.duration_ms:.1f}ms",
    ]
    if result.aslr_slide:
        stats.append(f"ASLR_slide={hex(result.aslr_slide)}")
    if result.loops_folded_a or result.loops_folded_b:
        stats.append(f"loops_folded={result.loops_folded_a}/{result.loops_folded_b}")
    out.append("  " + p.dim(" · ".join(stats)))
    out.append(p.dim(bar))

    # Executive Diagnosis Box
    out.append("")
    out.append(p.bold_yellow("WHY DID THIS HAPPEN? (Executive Diagnosis)"))
    for line in result.executive_summary:
        out.append(f"  {line}")

    if not result.divergences:
        return "\n".join(out)

    # Ranked Divergences List
    show_count = len(result.divergences) if verbose else min(5, len(result.divergences))
    out.append("")
    out.append(p.bold(f"DIVERGENCE POINTS (showing top {show_count} of {len(result.divergences)})"))

    for div in result.divergences[:show_count]:
        out.append("")
        out.append(format_divergence_detail(div, result.label_a, result.label_b, use_color=use_color, compact=not verbose))

    return "\n".join(out)


def format_divergence_detail(
    div: Divergence,
    label_a: str,
    label_b: str,
    *,
    use_color: bool = True,
    compact: bool = False,
) -> str:
    """Format a single divergence with aligned prefix, state delta table, causal chain, and path split."""
    p = _Palette(use_color)
    out: list[str] = []

    tag_color = p.bold_red if div.kind == "terminal_divergence" else p.bold_yellow
    badge = tag_color(f"[#{div.id} {div.kind.upper()} · score {div.score:.0f}/100]")
    out.append(f"  {badge}")
    out.append(f"  {p.bold(div.one_liner)}")

    # State deltas table
    if div.state_deltas:
        out.append("")
        out.append(f"  {p.cyan('State Diff at Branch:')}")
        limit = 6 if compact else 14
        for d in div.state_deltas[:limit]:
            marker = p.bold_yellow("★") if d.relevant else p.dim("·")
            kind_tag = p.dim(f"({d.kind})")
            out.append(
                f"    {marker} {p.bold(d.name):<24} {kind_tag:<12} "
                f"{p.red('A: ' + d.value_a):<24}  {p.green('B: ' + d.value_b)}"
            )

    # Causal Back-Slice Chain
    if div.causal_chain:
        out.append("")
        out.append(f"  {p.magenta('Causal Back-Slice (Value Origin → Branch):')}")
        for idx, link in enumerate(div.causal_chain):
            prefix = "└─" if idx == len(div.causal_chain) - 1 else "├─"
            role_tag = p.dim(f"[{link.role}]")
            out.append(
                f"    {prefix} {role_tag} {p.cyan(link.location)}  {link.instruction}"
            )
            if link.value_a or link.value_b:
                out.append(
                    f"       {p.dim(link.variable + ':')} {p.red(link.value_a)}  vs  {p.green(link.value_b)}"
                )

    # Context before fork + Split preview
    if div.context_before or div.path_a_preview or div.path_b_preview:
        out.append("")
        out.append(f"  {p.cyan('Execution Split:')}")
        ctx_limit = 3 if compact else len(div.context_before)
        for ea, _eb in div.context_before[-ctx_limit:]:
            is_fork = div.fork_event_a is not None and ea.seq == div.fork_event_a.seq
            is_cond = div.condition_event_a is not None and ea.seq == div.condition_event_a.seq
            mark = p.bold_yellow(">>") if is_fork else (p.yellow("=>") if is_cond else p.dim("  "))
            out.append(f"    {mark} {p.dim(ea.display_address()):<28} {ea.display_text()}")

        preview_limit = 3 if compact else len(div.path_a_preview)
        if div.path_a_preview:
            out.append(f"    {p.bold_red(f'--- {label_a} ({div.divergent_steps_a} steps) ---')}")
            for ev in div.path_a_preview[:preview_limit]:
                sym = f"  ; {ev.symbol}" if ev.symbol else ""
                out.append(f"    {p.red('A-')} {ev.display_address():<28} {ev.display_text()}{p.dim(sym)}")
        if div.path_b_preview:
            out.append(f"    {p.bold_green(f'+++ {label_b} ({div.divergent_steps_b} steps) +++')}")
            for ev in div.path_b_preview[:preview_limit]:
                sym = f"  ; {ev.symbol}" if ev.symbol else ""
                out.append(f"    {p.green('B+')} {ev.display_address():<28} {ev.display_text()}{p.dim(sym)}")

        if div.reconverged:
            out.append(f"    {p.dim(f'==> Reconverged at {div.reconverge_location}')}")
        else:
            out.append(f"    {p.bold_red('==> Never reconverged (terminal branch)')}")

    return "\n".join(out)


def format_call_tree(ct: CallTreeDiff, label_a: str, label_b: str, *, use_color: bool = True) -> str:
    p = _Palette(use_color)
    out = [p.bold_cyan("Call-Tree & Return-Value Diff")]
    if ct.only_in_a:
        out.append(f"\n  {p.bold_red(f'Called ONLY in {label_a}:')}")
        for item in ct.only_in_a[:15]:
            out.append(f"    - {item['function']} ({item['calls_a']}x)")
    if ct.only_in_b:
        out.append(f"\n  {p.bold_green(f'Called ONLY in {label_b}:')}")
        for item in ct.only_in_b[:15]:
            out.append(f"    + {item['function']} ({item['calls_b']}x)")
    if ct.return_diffs:
        out.append(f"\n  {p.bold_yellow('Differing Return Values:')}")
        for item in ct.return_diffs[:15]:
            out.append(
                f"    ~ {item['function']}: {p.red(str(item['returns_a']))} vs {p.green(str(item['returns_b']))}"
            )
    if ct.count_diffs:
        out.append(f"\n  {p.cyan('Call Count Differences:')}")
        for item in ct.count_diffs[:15]:
            out.append(f"    * {item['function']}: A={item['calls_a']}x vs B={item['calls_b']}x")
    if len(out) == 1:
        out.append("  No function-level call or return differences detected.")
    return "\n".join(out)


def format_markdown(result: DiffResult) -> str:
    """Clean GitHub-flavored Markdown report for issues, PRs, and writeups."""
    lines = [
        "# WhyBranch Differential Execution Report",
        "",
        f"- **{result.label_a}**: `{result.trace_a_name}` ({result.total_steps_a:,} steps)",
        f"- **{result.label_b}**: `{result.trace_b_name}` ({result.total_steps_b:,} steps)",
        f"- **Identical Execution Stripped**: `{result.stripped_identical_pct:.1f}%` · **Arch**: `{result.arch}` · **Divergences**: `{len(result.divergences)}`",
    ]
    if result.aslr_slide:
        lines.append(f"- **Auto-Detected ASLR Slide**: `{hex(result.aslr_slide)}`")

    lines.extend(["", "## Executive Diagnosis", ""])
    for line in result.executive_summary:
        lines.append(f"> {line}")

    for div in result.divergences[:10]:
        lines.extend([
            "",
            f"### Divergence #{div.id} — `{div.kind}` (Score {div.score:.0f}/100)",
            "",
            div.one_liner,
            "",
        ])
        if div.state_deltas:
            lines.extend([
                f"| State | Kind | {result.label_a} | {result.label_b} |",
                "| :--- | :--- | :--- | :--- |",
            ])
            for d in div.state_deltas[:10]:
                star = "★ " if d.relevant else ""
                lines.append(f"| {star}`{d.name}` | {d.kind} | `{d.value_a}` | `{d.value_b}` |")
            lines.append("")
        if div.causal_chain:
            lines.append("**Causal Back-Slice:**")
            for c in div.causal_chain:
                lines.append(
                    f"- `[{c.role}]` `{c.location}` — `{c.instruction}` "
                    f"(`{c.variable}`: `{c.value_a}` vs `{c.value_b}`)"
                )
            lines.append("")

    return "\n".join(lines)


def format_json(result: DiffResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def format_consensus_ai(result: object) -> str:
    """Ultra-concise 5-line consensus diagnosis for AI agents and engineers."""
    from whybranch.engine.consensus import ConsensusResult

    assert isinstance(result, ConsensusResult)
    lines = [
        f"[WhyBranch Consensus] {len(result.fail_names)} Fail vs {len(result.ok_names)} Success traces | "
        f"{result.total_cross_pairs} cross-pairs | eliminated {len(result.eliminated_flaky)} flaky branch(es)"
    ]
    for line in result.executive_summary:
        lines.append(f"  {line}")
    return "\n".join(lines)


def format_consensus_pretty(result: object, *, use_color: bool = True) -> str:
    """Colorized terminal output for N-vs-M consensus differential analysis."""
    from whybranch.engine.consensus import ConsensusResult

    assert isinstance(result, ConsensusResult)
    p = _Palette(use_color)
    bar = "─" * 78
    out = [
        p.bold_cyan("WhyBranch — Multi-Run Consensus Differential Analysis (N Fail vs M Success)"),
        p.dim(bar),
        f"  {p.red('FAIL GROUP')} ({len(result.fail_names)}): {', '.join(result.fail_names[:4])}",
        f"  {p.green('OK GROUP')}   ({len(result.ok_names)}): {', '.join(result.ok_names[:4])}",
        "  " + p.dim(
            f"arch={result.arch} · cross_pairs={result.total_cross_pairs} · "
            f"intra_checks={result.intra_fail_pairs + result.intra_ok_pairs} · "
            f"flaky_eliminated={len(result.eliminated_flaky)} · time={result.duration_ms:.1f}ms"
        ),
        p.dim(bar),
        "",
        p.bold_yellow("DETERMINISTIC ROOT-CAUSE CONSENSUS"),
    ]
    for line in result.executive_summary:
        out.append(f"  {line}")

    if result.consensus_divergences:
        out.append("")
        out.append(p.bold(f"CONSENSUS DIVERGENCES ({len(result.consensus_divergences)})"))
        for cd in result.consensus_divergences[:6]:
            out.append("")
            out.append(
                f"  {p.bold_green(f'[#{cd.id} CONSENSUS {cd.consistency_pct:.0f}% · score {cd.consensus_score:.0f}/100]')}"
            )
            out.append(f"  {p.bold(cd.one_liner)}")
            if cd.state_invariants:
                out.append(f"  {p.cyan('State Invariants Across All Runs:')}")
                for inv in cd.state_invariants[:6]:
                    tag = p.bold_yellow("★ DISJOINT") if inv.disjoint else p.dim("  overlap ")
                    out.append(
                        f"    {tag}  {p.bold(inv.name):<28} "
                        f"{p.red('Fail: ' + ', '.join(inv.fail_values)):<24} "
                        f"{p.green('OK: ' + ', '.join(inv.ok_values))}"
                    )

    if result.eliminated_flaky:
        out.append("")
        out.append(p.bold_red(f"ELIMINATED FLAKY / NON-DETERMINISTIC BRANCHES ({len(result.eliminated_flaky)})"))
        for fl in result.eliminated_flaky[:10]:
            sym = fl["symbol"] or fl["location"]
            jitter = f"fail_jitter={fl['flaky_in_fail_pairs']} ok_jitter={fl['flaky_in_ok_pairs']}"
            out.append(
                f"  {p.dim('✗')} {p.yellow(sym):<28} {p.dim(fl['location']):<22} {p.dim(jitter)}"
            )

    return "\n".join(out)


def format_consensus_markdown(result: object) -> str:
    from whybranch.engine.consensus import ConsensusResult

    assert isinstance(result, ConsensusResult)
    lines = [
        "# WhyBranch Multi-Run Consensus Report",
        "",
        f"- **Fail Group ({len(result.fail_names)})**: {', '.join(f'`{n}`' for n in result.fail_names)}",
        f"- **Success Group ({len(result.ok_names)})**: {', '.join(f'`{n}`' for n in result.ok_names)}",
        f"- **Flaky Branches Eliminated**: `{len(result.eliminated_flaky)}`",
        "",
        "## Consensus Diagnosis",
        "",
    ]
    for line in result.executive_summary:
        lines.append(f"> {line}")
    if result.eliminated_flaky:
        lines.extend(["", "## Eliminated Flaky Branches", ""])
        for fl in result.eliminated_flaky:
            lines.append(f"- `{fl['symbol'] or fl['location']}` (`{fl['location']}`) — {fl['reason']}")
    return "\n".join(lines)
