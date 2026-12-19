"""End-to-end tests for the WhyBranch MCP server (direct + stdio newline & Content-Length framing)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from whybranch.mcp_server import WhyBranchMCPServer

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


class TestMCPServer(unittest.TestCase):
    def test_mcp_protocol_tools_resources_prompts(self) -> None:
        srv = WhyBranchMCPServer()

        # 1. initialize
        init = srv.handle_message({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1.0"}},
        })
        assert init is not None
        self.assertEqual(init["result"]["serverInfo"]["name"], "whybranch")
        self.assertEqual(init["result"]["protocolVersion"], "2025-03-26")

        # 2. tools/list
        tools_resp = srv.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert tools_resp is not None
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        self.assertEqual(
            tool_names,
            {
                "diff_traces",
                "consensus_diff_traces",
                "inspect_divergence",
                "backtrace_value",
                "diff_call_tree",
                "summarize_trace",
                "query_trace_window",
                "inspect_symbols",
                "capture_traces",
                "export_ecosystem_handoff",
                "generate_recorder",
                "record_python_diff",
            },
        )

        # 3. diff_traces
        diff_resp = srv.handle_message({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "diff_traces",
                "arguments": {
                    "trace_a": str(EXAMPLES / "x86_item_check" / "run_a_fail.jsonl"),
                    "trace_b": str(EXAMPLES / "x86_item_check" / "run_b_ok.jsonl"),
                },
            },
        })
        assert diff_resp is not None
        self.assertFalse(diff_resp["result"]["isError"])
        diff_data = json.loads(diff_resp["result"]["content"][0]["text"])
        sid = diff_data["session_id"]
        self.assertTrue(sid.startswith("wb_"))
        self.assertIn("[rcx+0x44]", diff_data["summary_text"])

        # 4. inspect_divergence using cached session_id
        ins_resp = srv.handle_message({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "inspect_divergence", "arguments": {"session_id": sid, "divergence_id": 1}},
        })
        assert ins_resp is not None
        ins_data = json.loads(ins_resp["result"]["content"][0]["text"])
        self.assertEqual(ins_data["divergence"]["kind"], "terminal_divergence")

        # 5. backtrace_value
        bt_resp = srv.handle_message({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "backtrace_value", "arguments": {"session_id": sid, "divergence_id": 1, "variable": "[rcx+0x44]"}},
        })
        assert bt_resp is not None
        bt_data = json.loads(bt_resp["result"]["content"][0]["text"])
        self.assertGreaterEqual(len(bt_data["events"]), 2)

        # 6. diff_call_tree & query_trace_window
        ct_resp = srv.handle_message({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "diff_call_tree", "arguments": {"session_id": sid}},
        })
        assert ct_resp is not None
        self.assertIn("err_cannot_use_item", ct_resp["result"]["content"][0]["text"])

        qw_resp = srv.handle_message({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "query_trace_window", "arguments": {"session_id": sid, "side": "a", "filter_text": "can_use_item"}},
        })
        assert qw_resp is not None
        qw_data = json.loads(qw_resp["result"]["content"][0]["text"])
        self.assertGreaterEqual(qw_data["returned"], 5)

        # 7. record_python_diff
        py_resp = srv.handle_message({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "record_python_diff",
                "arguments": {
                    "script_path": str(EXAMPLES / "python_order_checkout" / "checkout.py"),
                    "args_a": ["--user", "alice", "--coupon", "SAVE20"],
                    "args_b": ["--user", "bob", "--coupon", "SAVE20"],
                },
            },
        })
        assert py_resp is not None
        self.assertFalse(py_resp["result"]["isError"])
        self.assertIn("eligible", py_resp["result"]["content"][0]["text"])

        # 8. resources & prompts
        res_read = srv.handle_message({"jsonrpc": "2.0", "id": 9, "method": "resources/read", "params": {"uri": "whybranch://sessions"}})
        assert res_read is not None
        sessions_list = json.loads(res_read["result"]["contents"][0]["text"])
        self.assertGreaterEqual(len(sessions_list), 2)

        prompt_get = srv.handle_message({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "prompts/get",
            "params": {"name": "diagnose_divergence", "arguments": {"trace_a": "a.jsonl", "trace_b": "b.jsonl"}},
        })
        assert prompt_get is not None
        self.assertIn("diff_traces", prompt_get["result"]["messages"][0]["content"]["text"])

    def test_mcp_stdio_newline_and_content_length(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")

        # Test newline-delimited JSON-RPC over real subprocess stdio
        reqs = (
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}) + "\n"
        )
        proc = subprocess.run(
            [sys.executable, "-m", "whybranch", "mcp"],
            input=reqs.encode("utf-8"),
            capture_output=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
        lines = [ln for ln in proc.stdout.decode("utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(json.loads(lines[0])["id"], 1)
        self.assertEqual(json.loads(lines[1])["id"], 2)

        # Test Content-Length framing
        body = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}).encode("utf-8")
        framed = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
        proc2 = subprocess.run(
            [sys.executable, "-m", "whybranch", "mcp"],
            input=framed,
            capture_output=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(proc2.returncode, 0)
        out_str = proc2.stdout.decode("utf-8")
        self.assertIn("Content-Length:", out_str)
        self.assertIn('"id": 99', out_str)


if __name__ == "__main__":
    unittest.main()
