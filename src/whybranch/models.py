"""Core data models for WhyBranch differential execution tracing."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class ModuleInfo:
    """Loaded executable or shared library image metadata."""

    name: str
    base: int
    size: int = 0
    path: str = ""

    def contains(self, addr: int) -> bool:
        if self.size > 0:
            return self.base <= addr < self.base + self.size
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "base": f"0x{self.base:x}",
            "size": self.size,
            "path": self.path,
        }


@dataclass(slots=True)
class MemoryAccess:
    """A single memory read or write recorded at an instruction step."""

    address: int
    value: str  # Hex bytes or formatted scalar value, e.g. "0x00" or "00000001"
    size: int = 0
    access: str = "read"  # "read" | "write"
    expr: str = ""  # Optional operand expression, e.g. "[rcx+0x44]"

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "address": f"0x{self.address:x}",
            "value": self.value,
            "access": self.access,
        }
        if self.size:
            d["size"] = self.size
        if self.expr:
            d["expr"] = self.expr
        return d


@dataclass(slots=True)
class TraceEvent:
    """A single executed step (machine instruction, basic block, or source line)."""

    seq: int  # 0-based sequential index in the original trace
    address: int = 0  # Raw instruction/block address (0 for pure source traces)
    module: str = ""  # Module/image name (e.g. "game.exe")
    offset: int | None = None  # Offset relative to module base (RVA)
    symbol: str = ""  # Function/symbol name (e.g. "can_use_item+0x20")
    mnemonic: str = ""  # Instruction mnemonic (e.g. "cmp", "je", "b.eq") or "line"
    operands: str = ""  # Instruction operands (e.g. "byte ptr [rcx+0x44], 1")
    disasm: str = ""  # Full disassembly or source line text
    raw_bytes: str = ""  # Optional hex instruction bytes
    regs: dict[str, int] = field(default_factory=dict)  # Register snapshot (lowercase keys)
    mem_reads: list[MemoryAccess] = field(default_factory=list)
    mem_writes: list[MemoryAccess] = field(default_factory=list)
    # Source-level fields (for Python / high-level traces)
    file: str = ""
    line: int = 0
    func: str = ""
    locals_state: dict[str, str] = field(default_factory=dict)
    event_kind: str = "insn"  # "insn" | "bb" | "line" | "call" | "return"
    return_value: str | None = None
    thread_id: int = 0
    call_depth: int = 0

    @property
    def is_source(self) -> bool:
        return bool(self.file and self.line > 0 and self.address == 0)

    def location_key(self) -> str:
        """Canonical ASLR-independent location key used for trace alignment."""
        if self.is_source:
            fname = self.file.replace("\\", "/").rsplit("/", 1)[-1]
            return f"{fname}:{self.line}:{self.func}"
        if self.module and self.offset is not None:
            return f"{self.module.lower()}+0x{self.offset:x}"
        if self.offset is not None:
            return f"base+0x{self.offset:x}"
        return f"0x{self.address:x}"

    def display_address(self) -> str:
        """Human-readable address or source location."""
        if self.is_source:
            fname = self.file.replace("\\", "/").rsplit("/", 1)[-1]
            if self.func:
                return f"{fname}:{self.line} ({self.func})"
            return f"{fname}:{self.line}"
        if self.module and self.offset is not None:
            return f"{self.module}+0x{self.offset:x}"
        if self.address:
            return f"0x{self.address:X}"
        return f"step#{self.seq}"

    def display_text(self) -> str:
        """Human-readable instruction or source code line."""
        if self.disasm:
            return self.disasm
        if self.mnemonic and self.operands:
            return f"{self.mnemonic} {self.operands}"
        if self.mnemonic:
            return self.mnemonic
        if self.raw_bytes:
            return f"<bytes:{self.raw_bytes}>"
        return self.display_address()

    def base_func_name(self) -> str:
        """Clean function name without +0xoffset suffix."""
        if self.func:
            return self.func
        if self.symbol:
            return self.symbol.split("+", 1)[0].strip()
        return ""

    def to_compact_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "seq": self.seq,
            "location": self.display_address(),
            "text": self.display_text(),
        }
        if self.address:
            d["address"] = f"0x{self.address:x}"
        if self.module:
            d["module"] = self.module
        if self.offset is not None:
            d["offset"] = f"0x{self.offset:x}"
        if self.symbol or self.func:
            d["symbol"] = self.symbol or self.func
        if self.regs:
            d["regs"] = {k: f"0x{v:x}" for k, v in self.regs.items()}
        if self.mem_reads:
            d["mem_reads"] = [m.to_dict() for m in self.mem_reads]
        if self.mem_writes:
            d["mem_writes"] = [m.to_dict() for m in self.mem_writes]
        if self.locals_state:
            d["locals"] = dict(self.locals_state)
        if self.return_value is not None:
            d["return_value"] = self.return_value
        if self.call_depth:
            d["call_depth"] = self.call_depth
        return d


@dataclass
class Trace:
    """A parsed execution trace ready for differential analysis."""

    name: str
    path: str = ""
    format: str = "jsonl"
    arch: str = "x86_64"  # "x86_64" | "x86" | "arm64" | "arm" | "riscv" | "python" | "unknown"
    modules: list[ModuleInfo] = field(default_factory=list)
    events: list[TraceEvent] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def is_source_trace(self) -> bool:
        if self.arch == "python":
            return True
        return bool(self.events) and self.events[0].is_source

    def summary(self) -> dict[str, Any]:
        unique_locs = len({e.location_key() for e in self.events})
        threads = sorted({e.thread_id for e in self.events})
        funcs: dict[str, int] = {}
        for ev in self.events:
            fn = ev.base_func_name()
            if fn:
                funcs[fn] = funcs.get(fn, 0) + 1
        top_funcs = sorted(funcs.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        return {
            "name": self.name,
            "path": self.path,
            "format": self.format,
            "arch": self.arch,
            "total_steps": len(self.events),
            "unique_locations": unique_locs,
            "threads": threads,
            "modules": [m.to_dict() for m in self.modules],
            "top_functions": [{"name": k, "steps": v} for k, v in top_funcs],
            "metadata": self.metadata,
        }


@dataclass(slots=True)
class StateDelta:
    """A differing register, memory operand, flag, or local variable between Run A and Run B."""

    name: str  # e.g. "rax", "[rcx+0x44]", "ZF", "user.has_key"
    kind: str  # "register" | "memory" | "flag" | "local" | "return"
    value_a: str
    value_b: str
    address_a: str = ""
    address_b: str = ""
    relevant: bool = False  # True if directly referenced by the branch/compare instruction

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "name": self.name,
            "kind": self.kind,
            "value_a": self.value_a,
            "value_b": self.value_b,
            "relevant": self.relevant,
        }
        if self.address_a:
            d["address_a"] = self.address_a
        if self.address_b:
            d["address_b"] = self.address_b
        return d


@dataclass(slots=True)
class CausalLink:
    """A step in the backward causal chain showing where a diverging state value originated."""

    seq_a: int
    seq_b: int
    location: str
    instruction: str
    symbol: str
    variable: str  # Register, memory expression, or local variable name
    value_a: str
    value_b: str
    role: str  # "branch" | "condition" | "first_diff" | "propagated" | "memory_write"

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq_a": self.seq_a,
            "seq_b": self.seq_b,
            "location": self.location,
            "instruction": self.instruction,
            "symbol": self.symbol,
            "variable": self.variable,
            "value_a": self.value_a,
            "value_b": self.value_b,
            "role": self.role,
        }


@dataclass
class Divergence:
    """A single control-flow or loop-count divergence discovered between Trace A and Trace B."""

    id: int
    kind: str  # "branch_divergence" | "terminal_divergence" | "loop_variance" | "entry_mismatch"
    score: float  # Higher = more likely to be the root cause (0..100)
    # Last aligned step immediately before paths split
    fork_seq_a: int
    fork_seq_b: int
    fork_event_a: TraceEvent | None
    fork_event_b: TraceEvent | None
    # Condition-setting instruction (e.g. `cmp`/`test` immediately preceding the branch)
    condition_event_a: TraceEvent | None = None
    condition_event_b: TraceEvent | None = None
    # First divergent instruction taken in A vs B
    next_event_a: TraceEvent | None = None
    next_event_b: TraceEvent | None = None
    # Branch outcome summary ("jumped" / "fell through" / "taken" / "not taken")
    outcome_a: str = ""
    outcome_b: str = ""
    # Reconvergence info (None if paths never reconverged — terminal!)
    reconverged: bool = False
    reconverge_seq_a: int | None = None
    reconverge_seq_b: int | None = None
    reconverge_location: str = ""
    # Size of the divergent bubble
    divergent_steps_a: int = 0
    divergent_steps_b: int = 0
    # Loop metadata if kind == "loop_variance"
    loop_iterations_a: int = 0
    loop_iterations_b: int = 0
    # State differences at the fork / condition instruction
    state_deltas: list[StateDelta] = field(default_factory=list)
    # Backward causal chain explaining where the differing value originated
    causal_chain: list[CausalLink] = field(default_factory=list)
    # Aligned context before the fork, and short preview of A/B divergent paths
    context_before: list[tuple[TraceEvent, TraceEvent]] = field(default_factory=list)
    path_a_preview: list[TraceEvent] = field(default_factory=list)
    path_b_preview: list[TraceEvent] = field(default_factory=list)
    # Human & AI ready concise explanation
    one_liner: str = ""
    explanation_lines: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "score": round(self.score, 2),
            "one_liner": self.one_liner,
            "explanation_lines": self.explanation_lines,
            "fork": {
                "seq_a": self.fork_seq_a,
                "seq_b": self.fork_seq_b,
                "location": self.fork_event_a.display_address() if self.fork_event_a else "",
                "symbol": (self.fork_event_a.symbol or self.fork_event_a.func) if self.fork_event_a else "",
                "instruction": self.fork_event_a.display_text() if self.fork_event_a else "",
                "outcome_a": self.outcome_a,
                "outcome_b": self.outcome_b,
            },
            "condition": (
                {
                    "seq_a": self.condition_event_a.seq,
                    "seq_b": self.condition_event_b.seq if self.condition_event_b else -1,
                    "location": self.condition_event_a.display_address(),
                    "instruction": self.condition_event_a.display_text(),
                }
                if self.condition_event_a
                else None
            ),
            "next_a": self.next_event_a.to_compact_dict() if self.next_event_a else None,
            "next_b": self.next_event_b.to_compact_dict() if self.next_event_b else None,
            "reconverged": self.reconverged,
            "reconverge_seq_a": self.reconverge_seq_a,
            "reconverge_seq_b": self.reconverge_seq_b,
            "reconverge_location": self.reconverge_location,
            "divergent_steps_a": self.divergent_steps_a,
            "divergent_steps_b": self.divergent_steps_b,
            "loop_iterations_a": self.loop_iterations_a,
            "loop_iterations_b": self.loop_iterations_b,
            "state_deltas": [s.to_dict() for s in self.state_deltas],
            "causal_chain": [c.to_dict() for c in self.causal_chain],
            "context_before": [
                {"a": a.to_compact_dict(), "b": b.to_compact_dict()}
                for a, b in self.context_before
            ],
            "path_a_preview": [e.to_compact_dict() for e in self.path_a_preview],
            "path_b_preview": [e.to_compact_dict() for e in self.path_b_preview],
        }


@dataclass
class CallTreeDiff:
    """High-level function call comparison between Trace A and Trace B."""

    only_in_a: list[dict[str, Any]] = field(default_factory=list)
    only_in_b: list[dict[str, Any]] = field(default_factory=list)
    count_diffs: list[dict[str, Any]] = field(default_factory=list)
    return_diffs: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "only_in_a": self.only_in_a,
            "only_in_b": self.only_in_b,
            "count_diffs": self.count_diffs,
            "return_diffs": self.return_diffs,
        }


@dataclass
class DiffOptions:
    """Configuration knobs for differential trace analysis."""

    label_a: str = "Run A (Fail)"
    label_b: str = "Run B (Success)"
    base_a: int | None = None
    base_b: int | None = None
    auto_rebase: bool = True
    fold_loops: bool = True
    include_loop_variances: bool = False
    anchor: str = ""  # Optional symbol or hex address to start aligning from
    thread_a: int | None = None
    thread_b: int | None = None
    ignore_modules: list[str] = field(default_factory=list)
    ignore_funcs: list[str] = field(default_factory=list)
    symbol_paths: list[str] = field(default_factory=list)
    context_before: int = 6
    preview_after: int = 8
    max_divergences: int = 25
    backslice_window: int = 80


@dataclass
class DiffResult:
    """Complete result of comparing Trace A against Trace B."""

    trace_a_name: str
    trace_b_name: str
    label_a: str
    label_b: str
    arch: str
    total_steps_a: int
    total_steps_b: int
    aligned_steps: int
    stripped_identical_pct: float
    aslr_slide: int  # Detected address offset (B - A) if auto-rebased
    loops_folded_a: int
    loops_folded_b: int
    divergences: list[Divergence]
    call_tree_diff: CallTreeDiff
    timeline: list[dict[str, Any]]  # Compressed timeline segments for Studio/HTML visualization
    executive_summary: list[str]  # Crisp 5-line AI & human ready diagnosis
    duration_ms: float = 0.0

    @property
    def primary_divergence(self) -> Divergence | None:
        return self.divergences[0] if self.divergences else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_a": self.trace_a_name,
            "trace_b": self.trace_b_name,
            "label_a": self.label_a,
            "label_b": self.label_b,
            "arch": self.arch,
            "stats": {
                "total_steps_a": self.total_steps_a,
                "total_steps_b": self.total_steps_b,
                "aligned_steps": self.aligned_steps,
                "stripped_identical_pct": round(self.stripped_identical_pct, 3),
                "aslr_slide": f"0x{self.aslr_slide:x}" if self.aslr_slide >= 0 else f"-0x{-self.aslr_slide:x}",
                "loops_folded_a": self.loops_folded_a,
                "loops_folded_b": self.loops_folded_b,
                "divergence_count": len(self.divergences),
                "duration_ms": round(self.duration_ms, 2),
            },
            "executive_summary": self.executive_summary,
            "divergences": [d.to_dict() for d in self.divergences],
            "call_tree_diff": self.call_tree_diff.to_dict(),
            "timeline": self.timeline,
        }
