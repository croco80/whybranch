# WhyBranch Architecture

WhyBranch transforms two potentially massive, noisy execution traces into a crisp 5-line diagnosis through a 5-stage deterministic pipeline.

## 1. Universal Trace Normalization (`whybranch.parsers`)

Every supported trace format — native JSONL, Tenet delta `.trace`, binary x64dbg `.trace64`/`.trace32`, DynamoRIO `drcov` v2, GDB/LLDB/WinDbg logs, Frida Stalker JSON, and live Python source traces — is normalized into a uniform `Trace` containing `TraceEvent` objects.

- **Stateful delta reconstruction**: Formats like Tenet and x64dbg only log registers that changed on each instruction. WhyBranch maintains a running register state machine during parsing so every instruction carries the complete register context needed for diffing and back-slicing.
- **Zero-dependency classification (`whybranch.disasm`)**: Classifies conditional branches (`je`, `jne`, `jnz`, `jg`, `b.eq`, `cbz`, Python `if`/`elif`), flag-setting comparisons (`cmp`, `test`, `ucomiss`, `tst`, `sub`, `and`), sub-register aliases (`al`/`eax`/`rax` → `rax`), and `RFLAGS` bits (`ZF`, `SF`, `CF`, `OF`). If `capstone` is installed, raw opcodes in binary traces are also disassembled automatically.

## 2. ASLR Rebasing & Slide Detection (`whybranch.engine.rebase`)

Comparing raw addresses across two executions fails whenever ASLR shifts the module load address.

1. If module maps or `--base-a`/`--base-b` are provided, addresses become `module+rva` keys (e.g., `game.exe+0x2a10`).
2. If no module map is provided and raw addresses have low overlap, WhyBranch runs **Automatic ASLR Slide Detection**:
   - **Disassembly 2-gram voting**: Matches consecutive disassembly pairs across traces and votes on page-aligned (`(addr_B - addr_A) & 0xFFF == 0`) slides.
   - **IP-delta fingerprinting**: Computes 4-step relative instruction-pointer deltas `(ip[i+1]-ip[i], ...)` which are completely ASLR-invariant even on stripped binaries with zero symbols and zero disassembly.

## 3. Exit-Preserving Loop Folding (`whybranch.engine.loop_fold`)

Real code frequently executes variable-length loops (scanning an inventory, walking a linked list, parsing headers) before reaching the critical `if` check.

- WhyBranch detects repeating cycles of period `1..32` in linear time.
- When a loop executes `N >= 3` full iterations, WhyBranch folds the **first `N - 1` iterations** into a single canonical `LOOP(body)` unit and **leaves the final iteration unfolded** at full instruction resolution.
- Result: differing loop counts (`4x` vs `6x` or `47x` vs `52x`) stay aligned without desynchronizing the rest of the trace, AND if the loop exited early via an internal `break` branch, that exact branch remains 100% visible!

## 4. Hierarchical Anchor-Guided Alignment (`whybranch.engine.aligner`)

To handle both 50-step unit traces and 100,000+ step native traces rapidly in pure Python:

1. **String-to-int interning**: Canonical location keys are interned to compact integer IDs.
2. **O(N) prefix/suffix stripping**: Identical entry/exit regions are stripped immediately.
3. **Patience Diff Unique Anchors**: Tokens appearing exactly once in both remaining slices are matched via Longest Increasing Subsequence (`O(U log U)` using `bisect`), dividing large traces into tiny bounded gaps.
4. **3-gram anchor fallback + exact local alignment**: Bounded gaps use `SequenceMatcher(autojunk=False)` to produce exact `equal` / `replace` / `insert` / `delete` chunks.

## 5. Causal Back-Slicing & Impact Scoring (`whybranch.engine.slicer`, `whybranch.engine.differ`)

For each divergent chunk:
- **Condition Pairing**: Walks backward 1–6 aligned steps from a conditional branch to pair it with its flag-setting `cmp`/`test` instruction.
- **State Attribution**: Diffs memory reads (`[rcx+0x44]`), CPU flags (`ZF`, `SF`, `CF`, `OF`), registers, and Python locals, prioritizing operands directly referenced by the compare/branch instruction.
- **Backward Value Origin**: Scans the aligned prefix to locate earlier memory writes or the earliest instruction where each relevant register/variable first became different between Run A and Run B.
- **Impact Scoring**: Ranks **non-reconverging (terminal)** and **return-flipping root-cause** divergences highest, large asymmetric bubbles second, and tiny reconverging noise bubbles (allocators, debug loggers) lowest so Divergence #1 is almost always the true root cause.

## 6. Symbol & Struct-Field Enrichment (`whybranch.symbols`)

Immediately after ASLR rebasing resolves `module+offset` RVAs, optional `--symbols` files are loaded with zero external dependencies (JSON/IDA/Ghidra maps, x64dbg `.dd64`/`.dd32`, MSVC `.map`, GNU `nm`, native PE32/PE32+ export tables, and native ELF32/ELF64 `.symtab`/`.dynsym`) and indexed via `O(log S)` binary search to resolve raw addresses to `func+0xoff` and annotate memory operands like `[rcx+0x44] /* ItemState.is_ready */`.

## 7. Multi-Run Consensus De-Flaking (`whybranch.engine.consensus`)

Given `N` failing traces and `M` succeeding traces:
1. **Intra-group stability checks** compare Fail-vs-Fail and Success-vs-Success to identify non-deterministic/flaky branches (timers, GC, cache misses) and filter them out.
2. **Cross-group consensus matrix** compares `(Fail_i, Success_j)` pairs to score consistency (`pairs_matched / total_pairs`), outcome determinism, and **100%-disjoint state invariants** across all runs.
