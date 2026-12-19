# Contributing to WhyBranch

Contributions are warmly welcomed! Whether you are adding a new trace format parser (e.g., Intel PT, QEMU plugin, WinDbg TTD CSV, ARM ETM), improving alignment heuristics, or polishing the Interactive Studio, here is how to get started.

## Local Setup

```bash
git clone https://github.com/croco80/whybranch.git
cd whybranch
pip install -e .
python -m unittest discover -s tests -v
```

## Design Principles

1. **Zero required runtime dependencies** — keep core parsing, alignment, CLI, Visual Studio, and MCP server pure Python 3.10+ stdlib. Optional accelerators (like `capstone`) must degrade gracefully.
2. **Signal over noise** — always favor crisp, actionable divergence explanations over dumping raw megabytes.
3. **Defensive & general-purpose debugging focus** — WhyBranch is a differential debugging and execution-analysis tool. PRs adding memory patching, evasion, or exploitation features are out of scope.
4. **Tests for every format & heuristic** — include minimal synthetic traces or unit tests demonstrating your change.
