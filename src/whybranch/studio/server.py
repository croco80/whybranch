"""Zero-dependency local HTTP/1.1 Interactive Visual Studio server (`whybranch studio`)."""

from __future__ import annotations

import json
import sys
import tempfile
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from whybranch.engine.consensus import consensus_diff_traces
from whybranch.engine.differ import diff_traces
from whybranch.models import DiffOptions, DiffResult
from whybranch.parsers import load_trace
from whybranch.recorders import record_python_script

STUDIO_HTML_PATH = Path(__file__).resolve().parent / "studio.html"

DEMOS = [
    {"id": "x86", "title": "x86-64 Item Check (ASLR + Loop + Struct Field Annotation)"},
    {"id": "consensus", "title": "N-vs-M Consensus: 3 Fail vs 3 Success (Flaky Noise Filtered!)"},
    {"id": "tenet", "title": "Tenet .trace Protocol Packet Validation"},
    {"id": "python", "title": "Python Live Checkout Eligibility Trace"},
    {"id": "drcov", "title": "DynamoRIO drcov Basic-Block Parser Diff (+ Symbol Map)"},
    {"id": "gdb", "title": "GDB Feature-Gate Trace Log"},
]


def _find_examples_dir() -> Path | None:
    for c in (
        Path.cwd() / "examples",
        Path(__file__).resolve().parents[3] / "examples",
        Path(__file__).resolve().parents[2] / "examples",
    ):
        if c.is_dir():
            return c
    return None


def _run_demo_kind(kind: str) -> DiffResult:
    ex_dir = _find_examples_dir()
    if ex_dir is None:
        raise FileNotFoundError("Bundled examples/ directory not found.")
    if kind == "consensus":
        cdir = ex_dir / "x86_consensus_flaky"
        fails = [load_trace(cdir / f"fail_{i}.jsonl") for i in (1, 2, 3)]
        oks = [load_trace(cdir / f"ok_{i}.jsonl") for i in (1, 2, 3)]
        sym_f = ex_dir / "x86_item_check" / "game.symbols.json"
        syms = [str(sym_f)] if sym_f.exists() else []
        cres = consensus_diff_traces(fails, oks, DiffOptions(symbol_paths=syms))
        return cres.to_studio_diff_result()

    if kind == "python":
        script = ex_dir / "python_order_checkout" / "checkout.py"
        with tempfile.TemporaryDirectory(prefix="whybranch_st_") as td:
            pa = Path(td) / "fail.jsonl"
            pb = Path(td) / "ok.jsonl"
            record_python_script(script, ["--user", "alice", "--coupon", "SAVE20"], pa)
            record_python_script(script, ["--user", "bob", "--coupon", "SAVE20"], pb)
            ta = load_trace(pa, name="checkout.py (alice)")
            tb = load_trace(pb, name="checkout.py (bob)")
            return diff_traces(ta, tb, DiffOptions(label_a="Alice (Fail)", label_b="Bob (Success)"))

    mapping = {
        "x86": ("x86_item_check/run_a_fail.jsonl", "x86_item_check/run_b_ok.jsonl", "Run A (Item Blocked)", "Run B (Item Used)", "x86_item_check/game.symbols.json"),
        "tenet": ("tenet_protocol_check/run_a_reject.trace", "tenet_protocol_check/run_b_accept.trace", "Run A (Rejected)", "Run B (Accepted)", ""),
        "drcov": ("drcov_parser/run_a_error.drcov", "drcov_parser/run_b_valid.drcov", "Run A (Error)", "Run B (Valid)", "drcov_parser/parser.symbols.json"),
        "gdb": ("gdb_feature_gate/run_a_denied.log", "gdb_feature_gate/run_b_allowed.log", "Run A (Denied)", "Run B (Allowed)", ""),
    }
    if kind not in mapping:
        raise ValueError(f"Unknown demo: {kind}")
    fa, fb, la, lb, sym_rel = mapping[kind]
    syms = [str(ex_dir / sym_rel)] if (sym_rel and (ex_dir / sym_rel).exists()) else []
    return diff_traces(load_trace(ex_dir / fa), load_trace(ex_dir / fb), DiffOptions(label_a=la, label_b=lb, symbol_paths=syms))


def create_studio_server(
    initial_result: DiffResult | None = None,
    host: str = "127.0.0.1",
    port: int = 7744,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer for WhyBranch Studio."""
    state: dict[str, Any] = {"result": initial_result}
    if state["result"] is None and _find_examples_dir() is not None:
        try:
            state["result"] = _run_demo_kind("x86")
        except Exception:
            pass

    studio_html = STUDIO_HTML_PATH.read_text(encoding="utf-8").replace("__WHYBRANCH_EMBEDDED_DATA__", "null")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, content_type: str, body: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path in ("/", "/index.html"):
                self._send(200, "text/html; charset=utf-8", studio_html.encode("utf-8"))
                return
            if parsed.path == "/api/state":
                res = state["result"]
                demos = DEMOS if _find_examples_dir() is not None else []
                payload = {"result": res.to_dict() if res else None, "demos": demos}
                self._send(200, "application/json; charset=utf-8", json.dumps(payload).encode("utf-8"))
                return
            if parsed.path == "/api/demo":
                qs = urllib.parse.parse_qs(parsed.query)
                kind = (qs.get("kind") or ["x86"])[0]
                try:
                    res = _run_demo_kind(kind)
                    state["result"] = res
                    self._send(200, "application/json; charset=utf-8", json.dumps(res.to_dict()).encode("utf-8"))
                except Exception as exc:
                    self._send(400, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))
                return
            self._send(404, "text/plain", b"Not Found")

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/api/diff":
                self._send(404, "text/plain", b"Not Found")
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                req = json.loads(raw.decode("utf-8"))
                ta = load_trace(str(req["content_a"]).encode("utf-8"), name=str(req.get("name_a", "trace_a")))
                tb = load_trace(str(req["content_b"]).encode("utf-8"), name=str(req.get("name_b", "trace_b")))
                res = diff_traces(
                    ta,
                    tb,
                    DiffOptions(
                        label_a=str(req.get("label_a", "Run A (Fail)")),
                        label_b=str(req.get("label_b", "Run B (Success)")),
                    ),
                )
                state["result"] = res
                self._send(200, "application/json; charset=utf-8", json.dumps(res.to_dict()).encode("utf-8"))
            except Exception as exc:
                self._send(400, "application/json", json.dumps({"error": str(exc)}).encode("utf-8"))

    return ThreadingHTTPServer((host, port), Handler)


def run_studio_server(
    *,
    initial_result: DiffResult | None = None,
    host: str = "127.0.0.1",
    port: int = 7744,
    open_browser: bool = True,
) -> None:
    httpd = create_studio_server(initial_result=initial_result, host=host, port=port)
    actual_port = httpd.server_address[1]
    url = f"http://{host}:{actual_port}/"
    print(f"WhyBranch Studio running at {url}  (Press Ctrl+C to stop)", file=sys.stderr)
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down WhyBranch Studio.", file=sys.stderr)
    finally:
        httpd.server_close()
