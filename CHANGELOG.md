# Changelog

All notable changes to WhyBranch will be documented in this file.

## [0.1.0] - 2026-12-19

### Added
- **Multi-format trace ingestion** with auto-detection and transparent `.gz` support:
  - WhyBranch Native JSONL / JSON & Frida Stalker JSON
  - Tenet `.trace` delta-state parser (`mr=`/`mw=` + reconstructed register snapshots)
  - x64dbg binary `.trace64`/`.trace32` (`TRAC`) and text logs (optional Capstone disassembly)
  - DynamoRIO `drcov` v2 binary & text basic-block tables
  - GDB, LLDB, WinDbg, and Linux `perf script` Intel PT branch trace logs
- **Differential analysis engine**:
  - Automatic ASLR slide detection (disassembly 2-grams + ASLR-invariant 4-step IP-delta fingerprints)
  - Exit-preserving execution loop folding (periods 1..32)
  - Hierarchical Patience LIS + 3-gram anchor sequence alignment
  - Backward causal attribution (condition pairing, RFLAGS/register/memory/local diffing, origin back-slicing)
  - Impact scoring with return-flipping & root-cause precedence
  - **Multi-run N-vs-M consensus differential analysis** (`whybranch consensus`) with intra-group flaky-branch elimination and disjoint state invariant discovery
  - **Universal zero-dependency symbol & struct-field enrichment** (`.json`, x64dbg `.dd64`, MSVC `.map`, GNU `nm`, native Windows PE export tables, native Linux ELF `.symtab`/`.dynsym`)
  - Call-tree & return-value diffing
- **CLI** (`diff`, `explain`, `inspect`, `calltree`, `summary`, `consensus`, `capture`, `record-py`, `run-py`, `recorder`, `studio`, `mcp`, `demo`)
- **Zero-dependency MCP Server** (`whybranch mcp`) with 11 tools, 2 resources, and 2 prompt workflows
- **Embedded Interactive Visual Studio** (`whybranch studio`) & standalone offline HTML diff reports (`--html`)
- **Zero-friction live capture wrapper** (`whybranch capture` supporting `python`, `gdb`, `lldb`, `frida`, `drrun`, `perf`, `rr`) & ready-to-use debugger recorder templates
- **6 bundled real-world demos** (`x86`, `consensus`, `tenet`, `python`, `drcov`, `gdb`)
