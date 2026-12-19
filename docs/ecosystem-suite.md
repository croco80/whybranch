# Unified RE Suite Integration (StructLens · WhyBranch · PatchBox · ChronoLift)

WhyBranch is designed to work standalone **or** as the differential-diagnosis bridge connecting your full local reverse-engineering suite:

```text
  StructLens (Live Struct, RTTI & VTable Reconstructor)
     │  exports: graph.json · entity.hpp · *.structlens.json
     ▼
  WhyBranch (Differential Execution Tracer — "Why Did This Happen?")
     │  imports: StructLens JSON/HPP/captures, PatchBox traces, ChronoLift VM traces
     │  exports: 5-line diagnosis · StructLens field hints · PatchBox patchbox.toml · ChronoLift slice targets
     ├──► PatchBox (Deterministic Hook & Binary Patch Sandbox — ABI audit + CoW rollback)
     └──► ChronoLift (Merkle Time-Tree VM + Proof-Carrying Binary Lifter)
```

---

## 1. Combined MCP Config (Antigravity / Claude Desktop / Cursor)

Wire **StructLens**, **WhyBranch**, and **PatchBox** together so your AI agent can reconstruct types, pinpoint diverging checks, and verify hooks/patches autonomously:

```json
{
  "mcpServers": {
    "structlens": {
      "command": "python",
      "args": ["-m", "structlens", "mcp"]
    },
    "whybranch": {
      "command": "python",
      "args": ["-m", "whybranch", "mcp"]
    },
    "patchbox": {
      "command": "patchbox-mcp",
      "args": []
    }
  }
}
```

---

## 2. StructLens ↔ WhyBranch

### Use StructLens JSON or C++20 Headers to Annotate WhyBranch Diffs
```bash
# Export object graph JSON or C++20 header from StructLens:
structlens replay entity.structlens.json --format json --out graph.json

# Pass directly into WhyBranch `--symbols`:
# Automatically annotates `[rcx+0x24]` -> `[rcx+0x24] /* Game_Player.flags_0x0024: uint32_t [masks=0x4] */`
# AND resolves VTable methods (`Game_Player::Get_float_0x18`)!
whybranch diff run_fail.jsonl run_ok.jsonl --symbols graph.json
whybranch diff run_fail.jsonl run_ok.jsonl --symbols entity.hpp
```

### Diff Two StructLens Captures Directly
```bash
whybranch diff fail.structlens.json ok.structlens.json --symbols graph.json
```

### Hand Discovered Diverging Offsets Back to StructLens
```bash
whybranch handoff structlens run_fail.jsonl run_ok.jsonl
```

---

## 3. WhyBranch ↔ PatchBox

### Generate a Ready-to-Run `patchbox.toml` From a Divergence
```bash
whybranch handoff patchbox run_fail.jsonl run_ok.jsonl \
  --snapshot snapshots/game.pbsnap \
  --structlens-json graph.json \
  -o patchbox.toml
```

### Diff Two PatchBox Fault/Execution Traces in WhyBranch
Save output from `patchbox_trace_fault` (baseline vs candidate hook) and compare directly:
```bash
whybranch diff baseline_trace.json candidate_trace.json
```

---

## 4. WhyBranch ↔ ChronoLift

- **ChronoLift → WhyBranch**: Feed ChronoLift deterministic VM trace JSON/JSONL (`step`, `tick`, `rip`, `disasm`, `mem_read`, `mem_write`, `reg_write`, `branch_taken`) directly into `whybranch diff` or `whybranch consensus` for loop folding, ASLR rebasing, multi-run de-flaking, and Visual Studio exploration.
- **WhyBranch → ChronoLift**: Run `whybranch handoff chronolift run_fail.jsonl run_ok.jsonl` to emit ChronoLift-compatible `fork_rip`, `backward_slice_target_addr`, and trace-event descriptors.
