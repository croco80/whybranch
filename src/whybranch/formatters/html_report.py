"""Standalone offline interactive HTML diff report generator.

Embeds the serialized DiffResult JSON directly into WhyBranch's zero-CDN
Visual Studio template so users can save and share a single self-contained
`.html` file that works completely offline in any browser.
"""

from __future__ import annotations

import json
from pathlib import Path

from whybranch.models import DiffResult


def _load_studio_template() -> str:
    template_path = Path(__file__).resolve().parents[1] / "studio" / "studio.html"
    return template_path.read_text(encoding="utf-8")


def render_html_report(result: DiffResult) -> str:
    """Render a self-contained single-file interactive HTML report."""
    template = _load_studio_template()
    payload = json.dumps(result.to_dict(), ensure_ascii=False)
    # Safely escape `</script>` sequences inside embedded JSON
    safe_payload = payload.replace("</", "<\\/")
    return template.replace("__WHYBRANCH_EMBEDDED_DATA__", safe_payload)


def write_html_report(result: DiffResult, output_path: str | Path) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_html_report(result), encoding="utf-8")
    return out
