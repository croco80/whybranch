# MCP Integration Guide

WhyBranch runs as a standard **Model Context Protocol (MCP)** stdio server (`whybranch mcp`), supporting both newline-delimited JSON-RPC 2.0 and `Content-Length` framing.

## Setup

### Claude Desktop (`claude_desktop_config.json`)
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

### Cursor / Windsurf / Antigravity (`.cursor/mcp.json` or MCP settings)
```json
{
  "mcpServers": {
    "whybranch": {
      "command": "whybranch",
      "args": ["mcp"]
    }
  }
}
```

### Claude Code CLI
```bash
claude mcp add whybranch -- python -m whybranch mcp
```

## Recommended AI Agent Workflow

1. **Diff First (`diff_traces`)**: Pass `trace_a`, `trace_b`, and optional `symbols`. Receive a 5-line executive diagnosis, top ranked divergence scores, and a cached `session_id` (usually < 400 tokens!).
2. **De-Flake Noisy Targets (`consensus_diff_traces`)**: When a target has timers, GC, or cache noise, pass multiple `fail_traces` and `ok_traces` to automatically eliminate flaky branches and isolate 100%-consistent disjoint state invariants.
3. **Drill Down (`inspect_divergence`)**: Call with `session_id` and `divergence_id: 1` to view the aligned instructions leading into the fork, exact compare/branch semantics, and differing register/flag/memory/local values.
4. **Trace Origin (`backtrace_value`)**: Pass the differing register or variable (e.g., `"[rcx+0x44]"` or `"eligible"`) to locate the exact upstream instruction where that value first diverged.
5. **High-Level Sanity Check (`diff_call_tree`)**: See which error or success functions were entered exclusively in Run A vs Run B and compare return values.
6. **Live Capture & Debugging (`capture_traces` / `record_python_diff`)**: Let the agent check installed host backends (`list_backends: true`), preview native capture plans (`dry_run: true`), or run live Python/native A-vs-B capture and immediately get the root-cause check in one tool call!
