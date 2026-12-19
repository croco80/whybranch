"""Output formatters for terminal, AI, Markdown, JSON, and standalone HTML."""

from whybranch.formatters.html_report import render_html_report, write_html_report
from whybranch.formatters.terminal import (
    format_ai,
    format_call_tree,
    format_consensus_ai,
    format_consensus_markdown,
    format_consensus_pretty,
    format_divergence_detail,
    format_json,
    format_markdown,
    format_pretty,
    should_use_color,
)

__all__ = [
    "format_ai",
    "format_call_tree",
    "format_consensus_ai",
    "format_consensus_markdown",
    "format_consensus_pretty",
    "format_divergence_detail",
    "format_json",
    "format_markdown",
    "format_pretty",
    "render_html_report",
    "should_use_color",
    "write_html_report",
]
