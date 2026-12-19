<div align="center">
  <img src="docs/logo.svg" alt="WhyBranch — Differential Execution Tracer" width="660" />
  <br /><br />
  <p>
    <strong>Strip away 99.9% of identical instructions and pinpoint the exact branch &amp; state check where two execution runs diverged.</strong><br />
    Zero external dependencies · Pure Python 3.10+ · <strong>CLI + MCP Server + Interactive Visual Studio</strong>
  </p>
  <p>
    <a href="#quick-start"><img src="https://img.shields.io/badge/dependencies-0%20required-10b981?style=flat-square" alt="Zero Dependencies" /></a>
    <a href="#supported-trace-formats"><img src="https://img.shields.io/badge/formats-11%20trace%20types-38bdf8?style=flat-square" alt="11 Trace Formats" /></a>
    <a href="#mcp-server-for-ai-agents"><img src="https://img.shields.io/badge/MCP-12%20tools%20%2B%20prompts-a78bfa?style=flat-square" alt="MCP Server" /></a>
    <a href="#multi-run-consensus-diffing-n-fail-vs-m-success"><img src="https://img.shields.io/badge/consensus-N%20vs%20M%20de--flaking-f43f5e?style=flat-square" alt="N vs M Consensus" /></a>
    <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-f59e0b?style=flat-square" alt="MIT OR Apache-2.0" /></a>
  </p>
</div>

---

## Why WhyBranch?

Reverse engineers, systems developers, and AI coding agents spend hours reading dozens of functions trying to answer one simple question:

> ***"Why did this action fail in Run A when it succeeded in Run B?"***

Instead of making a human (or an LLM) read 50 functions and guess why a check failed, record two short traces — **Trace A (Fail)** and **Trace B (Success)** — and let **WhyBranch** hand you a **5-line differential diagnosis**:

```text
[WhyBranch] Run A (Item Blocked) (34 steps) vs Run B (Item Used) (41 steps) | stripped 82.4% identical execution | ASLR slide 0x50000
  Fork: At game.exe+0x2a10 in `can_use_item`, `cmp byte ptr [rcx+0x44], 1` → `jne 0x14002a48` jumped in Run A (Item Blocked) ([rcx+0x44]=0x00) but fell through in Run B (Item Used) ([rcx+0x44]=0x01).
  Paths [checks: not equal (ZF=0)]: Run A (Item Blocked) → game.exe+0x2a48 (err_cannot_use_item+0x0)  |  Run B (Item Used) → game.exe+0x2a16 (use_item_effect+0x0)
  State diff: [rcx+0x44]: 0x00 vs 0x01 ; ZF: 0 vs 1 ; CF: 1 vs 0 ; SF: 1 vs 0
  Origin: `[rcx+0x44]` first diverged at game.exe+0x2a08 (`movzx eax, byte ptr [rcx+0x44]`): 0x00 (Run A (Item Blocked)) vs 0x01 (Run B (Item Used))
  Impact: TERMINAL divergence (never reconverged) — 5 remaining steps in Run A (Item Blocked) vs 7 in Run B (Item Used).
```

---

## What Makes WhyBranch Different from `diff`?

Naive text diffing breaks instantly on real execution traces due to ASLR, varying loop counts, and harmless cache/allocator jitter. WhyBranch solves the hard problems out of the box:

| Capability | `diff` / `difflib` | Manual Debugger Stepping | **WhyBranch** |
| :--- | :---: | :---: | :---: |
| **Automatic ASLR Slide Detection** (even on stripped traces!) | ✗ | Manual | **✓ (4KB IP-delta & disasm auto-rebase)** |
| **Loop Folding** (47× vs 52× iterations won't desync alignment) | ✗ | Manual | **✓ (keeps exit iteration unfolded!)** |
| **Condition & Branch Pairing** (`cmp`/`test` + `jne`/`b.eq`/`if`) | ✗ | Manual | **✓ (x86/x64, ARM64, RISC-V, Python)** |
| **Register, Flag (`ZF/SF/CF/OF`) & Memory Delta Attribution** | ✗ | Manual | **✓** |
| **Causal Back-Slicing** (where the differing value originated) | ✗ | Hours | **✓ (automatic backward slice)** |
| **N-vs-M Consensus Diffing** (eliminates flaky timers/GC/cache!) | ✗ | Manual | **✓ (Fail×Success matrix + intra-group de-flaking)** |
| **Symbol & Struct Enrichment** (JSON, `.dd64`, `.map`, `nm`, PE, ELF) | ✗ | Manual | **✓ (0-dep binary & struct-field annotator)** |
| **Zero-Friction Live Capture** (`python`, `gdb`, `lldb`, `frida`, `drrun`, `perf`, `rr`) | ✗ | Single tool | **✓ (`whybranch capture` one-liner)** |
| **Impact Scoring & Reconvergence Detection** (noise vs root cause) | ✗ | Manual | **✓ (terminal & return-flipping > noise)** |
| **8 Native Trace Formats** (Tenet, x64dbg, drcov, GDB, LLDB, WinDbg, Intel PT, Frida, JSONL) | ✗ | Single tool | **✓ (auto-detected + `.gz`)** |
| **MCP Server for AI Agents** (token-efficient progressive drill-down) | ✗ | ✗ | **✓ (11 tools, resources & prompts)** |
| **Interactive Local Visual Studio & Offline HTML Reports** | ✗ | ✗ | **✓ (zero-CDN single HTML file)** |
| **Zero Required Dependencies** | ✓ | ✗ | **✓ (`0` packages required)** |

---

## Quick Start

### Install

```bash
git clone https://github.com/croco80/whybranch.git
cd whybranch
pip install -e .

# Optional: enable automatic disassembly of raw bytes in binary x64dbg .trace64 files
pip install -e ".[disasm]"
```

### Try the Bundled Demos in 5 Seconds

```bash
# 1. Flagship x86-64 demo (ASLR slide + differing loop count + struct field annotation!)
whybranch demo --kind x86

# 2. Multi-run N-vs-M Consensus demo (3 Fail vs 3 Success — auto-eliminates 3 flaky branches!)
whybranch demo --kind consensus

# 3. Ultra-concise 5-line AI diagnosis
whybranch demo --kind x86 --format ai

# 4. Live Python execution recording & instant diff on a real checkout bug!
whybranch demo --kind python

# 5. Tenet .trace, DynamoRIO drcov (+ symbol enrichment!), and GDB trace log demos
whybranch demo --kind tenet
whybranch demo --kind drcov
whybranch demo --kind gdb

# 6. Export a standalone offline interactive HTML report (attach to issues/PRs!)
whybranch demo --kind consensus --html report.html

# 7. Launch the interactive local Visual Studio in your browser
whybranch studio
```

---

## Multi-Run Consensus Diffing (`N Fail` vs `M Success`)

Real applications have non-deterministic noise (timers, GC sweeps, cache hits/misses, thread ticks). Pass multiple failing runs and multiple succeeding runs to `whybranch consensus`:

```bash
whybranch consensus \
  --fail examples/x86_consensus_flaky/fail_*.jsonl \
  --ok examples/x86_consensus_flaky/ok_*.jsonl \
  --symbols examples/x86_item_check/game.symbols.json
```

WhyBranch compares **Fail-vs-Fail** and **Success-vs-Success** internally to prove which branches are flaky, eliminates them automatically, and highlights only **100%-consistent branches with disjoint state invariants** (`[rcx+0x44] /* ItemState.is_ready */` ALWAYS `0x00` in Fail vs ALWAYS `0x01` in Success).

---

## Symbol Maps & Binary Enrichment (`--symbols`)

Enrich raw addresses (`parser.exe+0x105c`, `[rcx+0x44]`) using zero-dependency parsers for **JSON/IDA/Ghidra maps**, **x64dbg `.dd64`/`.dd32`**, **MSVC `.map`**, **GNU `nm`**, **native Windows PE exports (`.dll`/`.exe`)**, and **native Linux ELF symbol tables (`.so`/binaries)**:

```bash
# Resolve stripped drcov offsets to real function names
whybranch diff examples/drcov_parser/run_a_error.drcov examples/drcov_parser/run_b_valid.drcov \
  --symbols examples/drcov_parser/parser.symbols.json

# Annotate memory offsets like [rcx+0x44] with struct field names (`/* ItemState.is_ready */`)
whybranch diff fail.jsonl ok.jsonl --symbols game.symbols.json --symbols game.dll
```

---

## Zero-Friction Live Capture (`whybranch capture`)

Inspect what tracers are installed on your machine and capture+diff Run A vs Run B in one command (auto-selecting `python`, `gdb`, `lldb`, `frida`, `drrun`, `perf` Intel PT, or `rr`):

```bash
# Detect installed backends on this host
whybranch capture --list-backends

# One-command live capture & instant diff
whybranch capture --backend auto \
  --a "examples/python_order_checkout/checkout.py --user alice --coupon SAVE20" \
  --b "examples/python_order_checkout/checkout.py --user bob --coupon SAVE20"

# Preview native GDB / LLDB / DynamoRIO / Intel PT capture commands without running
whybranch capture --backend gdb --target can_use_item --dry-run --a "./game --fail" --b "./game --ok"
```

---

## CLI Reference

```bash
# Compare any two traces (format auto-detected; supports .gz)
whybranch diff run_fail.trace run_ok.trace

# Crisp 5-line diagnosis (ideal for pasting into issues, logs, or LLMs)
whybranch explain run_fail.trace run_ok.trace

# Deep-dive into Divergence #1 (aligned prefix, register/memory table, back-slice, A/B split)
whybranch inspect run_fail.trace run_ok.trace --id 1

# High-level function call-tree & return-value comparison
whybranch calltree run_fail.trace run_ok.trace

# Record & immediately diff TWO live Python runs with zero instrumentation!
whybranch run-py \
  --a "app.py --user alice --coupon SAVE20" \
  --b "app.py --user bob --coupon SAVE20"

# Generate ready-to-use trace recorder scripts for your debugger
whybranch recorder gdb --target can_use_item -o record_gdb.py
whybranch recorder lldb --target can_use_item -o record_lldb.py
whybranch recorder frida --target can_use_item -o record_frida.js
whybranch recorder x64dbg --target 0x14002900
whybranch recorder windbg --target game!can_use_item

# Filter out OS/runtime noise or anchor alignment at a specific function
whybranch diff fail.jsonl ok.jsonl --anchor can_use_item --ignore-module ntdll.dll --ignore-func malloc

# Launch interactive Visual Studio on two traces
whybranch studio fail.jsonl ok.jsonl --port 7744
```

---

## MCP Server for AI Agents

WhyBranch includes a zero-dependency **Model Context Protocol (MCP)** server (`whybranch mcp`) designed for **token-efficient progressive disclosure**: instead of dumping megabytes of raw trace logs into an LLM context window, the AI calls `diff_traces` to get a 5-line diagnosis + `session_id`, then drills into `inspect_divergence` or `backtrace_value` only when needed.

### Exposed MCP Tools (12)

| Tool | Purpose |
| :--- | :--- |
| `diff_traces` | Align Trace A vs B, auto-rebase ASLR, enrich optional symbols (including StructLens JSON/HPP), fold loops, return 5-line diagnosis + ranked divergences + `session_id`. |
| `consensus_diff_traces` | Multi-run **N-Fail vs M-Success** consensus analysis: eliminates flaky/non-deterministic branches and extracts 100%-disjoint state invariants. |
| `inspect_divergence` | Inspect aligned prefix, condition/branch decoding, register/flag/memory/local deltas, and A/B paths for any divergence ID. |
| `backtrace_value` | Trace a specific register, memory operand (`[rcx+0x44]`), or variable backward to find where it first diverged. |
| `diff_call_tree` | Compare functions executed exclusively in A or B, call counts, and differing return values. |
| `summarize_trace` | Inspect format, arch, step count, unique locations, modules, threads, and hottest functions of a trace file. |
| `query_trace_window` | Read a bounded slice of trace events (by step range or substring filter) without flooding LLM context. |
| `inspect_symbols` | Parse and preview function symbols & struct fields from JSON, StructLens graphs, C/C++ headers, `.dd64`, `.map`, `nm`, PE `.dll`/`.exe`, or ELF binaries. |
| `capture_traces` | Detect installed host backends, preview capture plans (`dry_run`), or execute live Run A vs Run B capture + diff. |
| `export_ecosystem_handoff` | Export a divergence handoff directly for **StructLens** (`inspect_object`/`annotate_field`), **PatchBox** (`patchbox.toml` + MCP calls), or **ChronoLift** (Merkle Time-Tree slice target). |
| `generate_recorder` | Emit ready-to-paste trace recorder scripts for `gdb`, `lldb`, `x64dbg`, `frida`, `windbg`, or `python`. |
| `record_python_diff` | Live-record a Python script under two argument lists and immediately return the differential diagnosis. |

---

## Ecosystem Compatibility (StructLens · PatchBox · ChronoLift)

WhyBranch natively interoperates with sibling RE CLI/MCP tools:
- **[StructLens](https://github.com/croco80/structlens)**: Export directly from StructLens with `--format whybranch`, or load StructLens `ObjectGraph` JSON (`graph.json`) & C++20 headers (`.hpp`) via `--symbols` for semantic field & VTable annotation; diff `.structlens.json` capture bundles directly; export `inspect_object`/`annotate_field` handoffs (`whybranch handoff structlens`).
- **[PatchBox](https://github.com/croco80/patchbox)**: Diff PatchBox `patchbox_trace_fault` JSON or `--export-whybranch` JSONL traces directly; generate ready-to-run `patchbox.toml` test suites & MCP calls from any divergence (`whybranch handoff patchbox`).
- **ChronoLift**: Ingest ChronoLift VM `TraceEvent` JSON/JSONL (`mem_read`, `mem_write`, `reg_write`, `branch_taken`) and export backward-slice descriptors (`whybranch handoff chronolift`).

See [docs/ecosystem-suite.md](docs/ecosystem-suite.md) for the combined 3-server MCP config and end-to-end workflow.

Also exposes MCP **Resources** (`whybranch://formats`, `whybranch://sessions`) and **Prompts** (`diagnose_divergence`, `setup_trace_capture`).

### Configure in Claude Desktop, Cursor, Antigravity, Windsurf, or Claude Code

Add to your MCP config JSON (e.g., `claude_desktop_config.json`, `.cursor/mcp.json`, or Antigravity MCP settings):

```json
{
  "mcpServers": {
    "whybranch": {
      "command": "python",
      "args": ["-m", "whybranch", "mcp"]
    }
  }
}
```

*(If installed globally via `pipx` / `pip`, you can simply set `"command": "whybranch", "args": ["mcp"]`.)*

See [docs/mcp-integration.md](docs/mcp-integration.md) for client-specific examples and prompt recipes.

---

## Supported Trace Formats

| Format | Extensions / Sniffing | What's Extracted |
| :--- | :--- | :--- |
| **WhyBranch JSONL / JSON** | `.jsonl`, `.wbtrace`, `.json` | Addresses, modules/offsets, symbols, disassembly, full/delta registers, memory reads/writes, call depth, thread IDs, Python source lines & locals |
| **Tenet `.trace`** | `.trace`, `.tenet` | Delta-reconstructed running registers (`rip=`, `rax=`, ...) + memory reads/writes (`mr=`, `mw=`) + optional inline `; sym \| disasm` |
| **x64dbg Binary & Text** | `.trace64`, `.trace32`, `.log` | Native binary `TRAC` parser (opcodes, reg deltas, mem accesses, optional Capstone disasm) + pipe-delimited `ADDR \| DISASM \| REG=VAL` logs |
| **DynamoRIO `drcov` v2** | `.drcov`, `.log` | Binary (`<IHH`) & text basic-block coverage tables with automatic `module+offset` ASLR resolution |
| **GDB / LLDB / WinDbg / Intel PT** | `.log`, `.txt` | `=> 0x... <sym>: disasm`, `-> 0x...`, WinDbg `` 00007ff6`... `` + register/memory dumps + Linux `perf script` Intel PT branch traces |
| **Frida Stalker JSON** | `.json`, `.jsonl` | Instruction/block traces with module/offset/register snapshots |
| **Live Python Tracer** | `whybranch run-py` / `record-py` | Zero-instrumentation `sys.settrace` line, call, return-value, and local/object-attribute diffing |

All formats also support transparent `.gz` gzip decompression. See [docs/trace-formats.md](docs/trace-formats.md) for full specs.

---

## Architecture Overview

```text
Trace A + Trace B (7 auto-detected formats)
        │
        ▼
  1. ASLR Rebaser       ──► Module+RVA mapping & 4KB page-aligned IP-delta slide detection
        │
        ▼
  2. Loop Folder        ──► Collapses repeating periods (1..32), keeping final iteration unfolded
        │
        ▼
  3. Hierarchical Align ──► O(N) prefix/suffix trim + Patience LIS unique anchors + local LCS
        │
        ▼
  4. Causal Back-Slicer ──► Pairs branch ↔ cmp/test, diffs regs/flags/mem/locals, slices value origin
        │
        ▼
  5. Scorer & Outputs   ──► Terminal · 5-Line AI · JSON · Markdown · Offline HTML · Studio · MCP
```

Read the full technical deep-dive in [docs/architecture.md](docs/architecture.md).

---

## Development & Testing

```bash
# Run the full test suite (stdlib unittest or pytest)
python -m unittest discover -s tests -v
```

---

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
