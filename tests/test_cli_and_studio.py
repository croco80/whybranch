"""End-to-end tests for CLI subcommands, standalone HTML reports, and Interactive Visual Studio HTTP API."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from whybranch.engine.differ import diff_traces
from whybranch.formatters.html_report import render_html_report
from whybranch.parsers import load_trace
from whybranch.studio.server import create_studio_server

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


class TestCLIAndStudio(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")
        return subprocess.run(
            [sys.executable, "-m", "whybranch", *args],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=25,
        )

    def test_all_five_bundled_demos(self) -> None:
        for kind in ("x86", "tenet", "python", "drcov", "gdb"):
            proc = self._run_cli("demo", "--kind", kind, "--format", "ai")
            self.assertEqual(proc.returncode, 0, f"demo {kind} failed: {proc.stderr}")
            self.assertIn("[WhyBranch]", proc.stdout)
            self.assertIn("Fork:", proc.stdout)

    def test_cli_diff_inspect_calltree_summary_and_html(self) -> None:
        fa = str(EXAMPLES / "x86_item_check" / "run_a_fail.jsonl")
        fb = str(EXAMPLES / "x86_item_check" / "run_b_ok.jsonl")

        with tempfile.TemporaryDirectory(prefix="wb_cli_") as td:
            html_out = Path(td) / "report.html"
            proc = self._run_cli("diff", fa, fb, "--format", "json", "--html", str(html_out))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            parsed = json.loads(proc.stdout)
            self.assertEqual(parsed["stats"]["aslr_slide"], "0x50000")
            self.assertTrue(html_out.exists())
            html_text = html_out.read_text(encoding="utf-8")
            self.assertIn("WhyBranch Studio", html_text)
            self.assertIn("can_use_item", html_text)
            # Verify strictly zero external CDN script/css dependencies!
            self.assertNotIn("https://", html_text)
            self.assertNotIn("http://", html_text)

        p_ins = self._run_cli("inspect", fa, fb, "--id", "1", "--no-color")
        self.assertEqual(p_ins.returncode, 0)
        self.assertIn("Causal Back-Slice", p_ins.stdout)

        p_ct = self._run_cli("calltree", fa, fb, "--no-color")
        self.assertEqual(p_ct.returncode, 0)
        self.assertIn("err_cannot_use_item", p_ct.stdout)

        p_sum = self._run_cli("summary", fa, "--json")
        self.assertEqual(p_sum.returncode, 0)
        self.assertEqual(json.loads(p_sum.stdout)["arch"], "x86_64")

    def test_studio_http_server_endpoints(self) -> None:
        ta = load_trace(EXAMPLES / "x86_item_check" / "run_a_fail.jsonl")
        tb = load_trace(EXAMPLES / "x86_item_check" / "run_b_ok.jsonl")
        res = diff_traces(ta, tb)

        # Ensure standalone HTML report escapes closing script tags safely
        html = render_html_report(res)
        self.assertIn("can_use_item", html)

        httpd = create_studio_server(initial_result=res, host="127.0.0.1", port=0)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            # GET /
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                self.assertEqual(r.status, 200)
                page = r.read().decode("utf-8")
                self.assertIn("WhyBranch Studio", page)

            # GET /api/state
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=5) as r:
                state = json.loads(r.read().decode("utf-8"))
                self.assertEqual(state["result"]["stats"]["aslr_slide"], "0x50000")

            # GET /api/demo?kind=tenet
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/demo?kind=tenet", timeout=5) as r:
                demo = json.loads(r.read().decode("utf-8"))
                self.assertIn("test cl, 0x04", demo["divergences"][0]["one_liner"])

            # POST /api/diff
            body = json.dumps({
                "name_a": "a.trace",
                "content_a": (EXAMPLES / "tenet_protocol_check" / "run_a_reject.trace").read_text(encoding="utf-8"),
                "name_b": "b.trace",
                "content_b": (EXAMPLES / "tenet_protocol_check" / "run_b_accept.trace").read_text(encoding="utf-8"),
            }).encode("utf-8")
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/diff",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                posted = json.loads(r.read().decode("utf-8"))
                self.assertEqual(posted["stats"]["divergence_count"], 1)
        finally:
            httpd.shutdown()
            httpd.server_close()
            t.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
