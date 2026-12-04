"""Strict report bundle writer (JSON, Markdown, CSP-hardened HTML, SVG card)."""

from __future__ import annotations

from datetime import datetime, timezone
import html
import json
from pathlib import Path
from typing import Any

from . import __version__


class OutputExistsError(FileExistsError):
    """Raised when --out points to an already-existing file or directory."""


def write_report_bundle(
    out_dir: Path,
    *,
    command: str,
    target: str,
    verdict: str,
    findings: list[dict[str, Any]],
    summary: dict[str, Any],
    token_budget: dict[str, Any] | None = None,
) -> Path:
    """Write report.json, report.md, report.html, and vcr-card.svg to a brand-new directory.

    Raises OutputExistsError if out_dir already exists.
    """
    if out_dir.exists():
        raise OutputExistsError(f"E_OUTPUT_EXISTS: Output path already exists: {out_dir}")

    out_dir.mkdir(parents=True, exist_ok=False)
    generated_at = datetime.now(timezone.utc).isoformat()
    budget = token_budget or {}

    payload = {
        "schema_version": "1.0",
        "tool": "mcp-vcr",
        "version": __version__,
        "generated_at": generated_at,
        "command": command,
        "target": target,
        "verdict": verdict,
        "finding_count": len(findings),
        "summary": summary,
        "token_budget": budget,
        "findings": findings,
    }

    (out_dir / "report.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (out_dir / "report.md").write_text(
        _render_markdown(payload),
        encoding="utf-8",
    )
    (out_dir / "report.html").write_text(
        _render_html(payload),
        encoding="utf-8",
    )
    (out_dir / "vcr-card.svg").write_text(
        _render_svg(payload),
        encoding="utf-8",
    )
    return out_dir


def _render_markdown(payload: dict[str, Any]) -> str:
    verdict = payload["verdict"]
    icon = "PASS" if verdict == "PASS" else "FAIL"
    lines = [
        f"# MCP-VCR Report — {icon}",
        "",
        f"- **Command**: `{payload['command']}`",
        f"- **Target**: `{payload['target']}`",
        f"- **Verdict**: **{verdict}**",
        f"- **Findings**: {payload['finding_count']}",
        f"- **Generated**: {payload['generated_at']}",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
    ]
    for k, v in (payload.get("summary") or {}).items():
        lines.append(f"| `{k}` | `{v}` |")

    budget = payload.get("token_budget") or {}
    if budget:
        lines.extend(
            [
                "",
                "## Schema Token Budget",
                "",
                "```json",
                json.dumps(budget, indent=2, ensure_ascii=False),
                "```",
            ]
        )

    findings = payload.get("findings") or []
    lines.extend(["", "## Findings", ""])
    if not findings:
        lines.append("No regressions or security issues detected.")
    else:
        lines.extend(
            [
                "| Code | Severity | Tool | Message |",
                "| --- | --- | --- | --- |",
            ]
        )
        for f in findings:
            msg = str(f.get("message", "")).replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{f.get('code', '')}` | `{f.get('severity', '')}` | `{f.get('tool', '')}` | {msg} |"
            )

    lines.append("")
    return "\n".join(lines)


def _render_html(payload: dict[str, Any]) -> str:
    verdict = str(payload["verdict"])
    is_pass = verdict == "PASS"
    badge_bg = "#166534" if is_pass else "#991b1b"
    badge_fg = "#dcfce7" if is_pass else "#fee2e2"
    accent = "#22c55e" if is_pass else "#ef4444"

    summary_rows = "".join(
        f"<tr><th>{html.escape(str(k))}</th><td><code>{html.escape(str(v))}</code></td></tr>"
        for k, v in (payload.get("summary") or {}).items()
    )

    findings = payload.get("findings") or []
    if not findings:
        findings_html = '<p class="ok">No regressions or security issues detected.</p>'
    else:
        rows = "".join(
            "<tr>"
            f"<td><code>{html.escape(str(f.get('code', '')))}</code></td>"
            f"<td><span class=\"sev\">{html.escape(str(f.get('severity', '')))}</span></td>"
            f"<td><code>{html.escape(str(f.get('tool', '')))}</code></td>"
            f"<td>{html.escape(str(f.get('message', '')))}</td>"
            "</tr>"
            for f in findings
        )
        findings_html = (
            "<table><thead><tr><th>Code</th><th>Severity</th><th>Tool</th><th>Message</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:;">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MCP-VCR Report — {html.escape(verdict)}</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: #0b0f17; color: #e5e7eb; margin: 0; padding: 32px; line-height: 1.5; }}
  .wrap {{ max-width: 960px; margin: 0 auto; }}
  .header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1f2937; padding-bottom: 16px; margin-bottom: 24px; }}
  .title {{ font-size: 24px; font-weight: 700; margin: 0; }}
  .badge {{ background: {badge_bg}; color: {badge_fg}; border: 1px solid {accent}; padding: 6px 14px; border-radius: 999px; font-weight: 700; letter-spacing: 0.05em; }}
  .meta {{ color: #9ca3af; font-size: 14px; margin-bottom: 24px; }}
  h2 {{ font-size: 16px; text-transform: uppercase; letter-spacing: 0.06em; color: #93c5fd; margin-top: 28px; }}
  table {{ width: 100%; border-collapse: collapse; background: #111827; border: 1px solid #1f2937; border-radius: 8px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #1f2937; vertical-align: top; font-size: 14px; }}
  th {{ color: #9ca3af; font-weight: 600; background: #0f172a; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; color: #f3f4f6; }}
  .sev {{ background: #7f1d1d; color: #fecaca; padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; }}
  .ok {{ background: #052e16; border: 1px solid #166534; color: #bbf7d0; padding: 12px 16px; border-radius: 8px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <h1 class="title">MCP-VCR Security &amp; Contract Report</h1>
    <span class="badge">{html.escape(verdict)}</span>
  </div>
  <div class="meta">
    Command: <code>{html.escape(str(payload['command']))}</code> &middot;
    Target: <code>{html.escape(str(payload['target']))}</code> &middot;
    Generated: <code>{html.escape(str(payload['generated_at']))}</code>
  </div>
  <h2>Summary</h2>
  <table><tbody>{summary_rows}</tbody></table>
  <h2>Findings ({payload['finding_count']})</h2>
  {findings_html}
</div>
</body>
</html>
"""


def _render_svg(payload: dict[str, Any]) -> str:
    verdict = str(payload["verdict"])
    is_pass = verdict == "PASS"
    status_bg = "#16a34a" if is_pass else "#dc2626"
    border = "#22c55e" if is_pass else "#ef4444"
    cmd = html.escape(str(payload["command"]).upper())
    target = html.escape(str(payload["target"])[:46])
    count = int(payload["finding_count"])
    budget = payload.get("token_budget") or {}
    tokens = budget.get("current_tokens", budget.get("total_tokens", 0))

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="560" height="148" viewBox="0 0 560 148" role="img" aria-label="MCP-VCR {html.escape(verdict)}">
  <rect width="560" height="148" rx="12" fill="#0b0f17" stroke="{border}" stroke-width="2"/>
  <text x="24" y="38" fill="#f8fafc" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="20" font-weight="700">MCP-VCR</text>
  <text x="122" y="38" fill="#94a3b8" font-family="ui-sans-serif, system-ui, sans-serif" font-size="14">{cmd} REPORT</text>
  <rect x="444" y="16" width="92" height="32" rx="16" fill="{status_bg}"/>
  <text x="490" y="37" text-anchor="middle" fill="#ffffff" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="15" font-weight="700">{html.escape(verdict)}</text>
  <text x="24" y="76" fill="#cbd5e1" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="13">Target: {target}</text>
  <text x="24" y="106" fill="#94a3b8" font-family="ui-sans-serif, system-ui, sans-serif" font-size="13">Findings: <tspan fill="#f8fafc" font-weight="700">{count}</tspan>   Schema Tokens: <tspan fill="#f8fafc" font-weight="700">{tokens}</tspan>   LLM Tokens Used: <tspan fill="#22c55e" font-weight="700">0</tspan></text>
  <text x="24" y="130" fill="#64748b" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="11">v{html.escape(__version__)} &middot; zero-dependency stdlib</text>
</svg>
"""
