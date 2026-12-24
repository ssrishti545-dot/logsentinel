"""Terminal, JSON, and XSS-safe HTML alert report renderers."""

from __future__ import annotations

import html
import json
from pathlib import Path

from .models import AnalysisReport

_RESET = "\033[0m"
_BOLD = "\033[1m"
_SEV_COLOR = {
    "critical": "\033[1;91m",
    "high": "\033[91m",
    "medium": "\033[93m",
    "low": "\033[92m",
}
_VERDICT_COLOR = {
    "CRITICAL": "\033[1;91m",
    "HIGH": "\033[91m",
    "MEDIUM": "\033[93m",
    "LOW": "\033[92m",
}
_VERDICT_HEX = {
    "CRITICAL": "#dc2626",
    "HIGH": "#ea580c",
    "MEDIUM": "#d97706",
    "LOW": "#16a34a",
}


def _paint(text: str, code: str, use_color: bool) -> str:
    return f"{code}{text}{_RESET}" if use_color else text


def render_terminal(report: AnalysisReport, use_color: bool = True, verbose: bool = False) -> str:
    sep = "=" * 74
    lines = [
        sep,
        _paint(f"LogSentinel Report  |  {report.source_file} ({report.log_type})", _BOLD, use_color),
        sep,
        _paint(f"Risk Score : {report.risk_score}/100  [{report.verdict}]", _VERDICT_COLOR.get(report.verdict, ""), use_color),
        f"Events     : {report.events_parsed} parsed, {report.events_skipped} skipped, {report.unique_ips} unique IPs",
        f"Mode       : {'online (AbuseIPDB/VT)' if report.online_enabled else 'offline (static)'}",
        "",
        _paint(f"Alerts ({len(report.alerts)})", _BOLD, use_color),
        "-" * 74,
    ]
    if not report.alerts:
        lines.append("  No threats detected.")
    else:
        for a in report.alerts:
            badge = _paint(f"[{a.severity.upper():8s}]", _SEV_COLOR.get(a.severity, ""), use_color)
            lines.append(f"  {badge} {a.rule_id} ({a.mitre_id}): {a.title}")
            meta = []
            if a.source_ip:
                meta.append(f"IP={a.source_ip}")
            if a.username:
                meta.append(f"User={a.username}")
            meta.append(f"Count={a.count}")
            lines.append(f"               {' | '.join(meta)}")
            if verbose:
                lines.append(f"               {a.description}")
                for ev in a.evidence[:2]:
                    lines.append(f"               > {ev}")
    if report.intel_notes:
        lines.append("")
        lines.append(_paint("Threat Intel Notes", _BOLD, use_color))
        lines.append("-" * 74)
        for note in report.intel_notes:
            lines.append(f"  * {note}")
    lines.append(sep)
    return "\n".join(lines)


def write_json_report(reports: list[AnalysisReport], output_path: str | Path) -> Path:
    path = Path(output_path)
    payload = reports[0].to_dict() if len(reports) == 1 else [r.to_dict() for r in reports]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _esc(val: object) -> str:
    return html.escape(str(val or ""), quote=True)


def render_html(reports: list[AnalysisReport]) -> str:
    cards: list[str] = []
    for r in reports:
        color = _VERDICT_HEX.get(r.verdict, "#475569")
        alert_rows = "".join(
            f"<tr>"
            f"<td><span class='sev sev-{_esc(a.severity)}'>{_esc(a.severity.upper())}</span></td>"
            f"<td><code>{_esc(a.rule_id)}</code><div class='muted'>{_esc(a.mitre_id)} &middot; {_esc(a.mitre_tactic)}</div></td>"
            f"<td><strong>{_esc(a.title)}</strong><div class='muted'>{_esc(a.description)}</div>"
            f"{''.join(f'<div class=\"ev\">{_esc(e)}</div>' for e in a.evidence[:3])}</td>"
            f"<td><code>{_esc(a.source_ip or a.username or '-')}</code><div class='muted'>{a.count} hit(s)</div></td>"
            f"</tr>"
            for a in r.alerts
        ) or "<tr><td colspan='4' class='muted'>No suspicious activity detected.</td></tr>"

        cards.append(
            f"""
            <section class="card">
              <div class="head">
                <div>
                  <div class="src">{_esc(r.source_file)} &middot; {_esc(r.log_type.upper())}</div>
                  <h2>{_esc(r.events_parsed)} events parsed &middot; {_esc(r.unique_ips)} unique IPs</h2>
                </div>
                <div class="badge" style="background:{color}">{r.risk_score}/100 &middot; {_esc(r.verdict)}</div>
              </div>
              <table>
                <thead><tr><th>Severity</th><th>Rule / MITRE</th><th>Detection Details</th><th>Actor / Hits</th></tr></thead>
                <tbody>{alert_rows}</tbody>
              </table>
            </section>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LogSentinel Alert Report</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:#0f172a; color:#e2e8f0; margin:0; padding:24px; }}
  .wrap {{ max-width:1100px; margin:0 auto; }}
  h1 {{ margin:0 0 6px; }}
  .sub {{ color:#94a3b8; margin:0 0 22px; font-size:14px; }}
  .card {{ background:#1e293b; border:1px solid #334155; border-radius:12px; padding:20px; margin-bottom:22px; }}
  .head {{ display:flex; justify-content:space-between; align-items:center; gap:14px; flex-wrap:wrap; margin-bottom:14px; }}
  .src {{ font-size:12px; color:#94a3b8; font-family:monospace; }}
  h2 {{ margin:4px 0 0; font-size:18px; }}
  .badge {{ color:#fff; font-weight:700; padding:7px 14px; border-radius:999px; font-size:13px; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ text-align:left; padding:9px 10px; border-bottom:1px solid #334155; vertical-align:top; word-break:break-word; }}
  th {{ color:#94a3b8; }}
  code {{ background:#0f172a; padding:2px 5px; border-radius:4px; font-size:12px; }}
  .muted {{ color:#94a3b8; font-size:12px; margin-top:3px; }}
  .ev {{ color:#7dd3fc; font-size:11px; font-family:monospace; margin-top:4px; background:#0f172a; padding:4px 6px; border-radius:4px; }}
  .sev {{ display:inline-block; padding:2px 7px; border-radius:6px; font-size:11px; font-weight:700; color:#fff; }}
  .sev-critical {{ background:#dc2626; }}
  .sev-high {{ background:#ea580c; }}
  .sev-medium {{ background:#d97706; }}
  .sev-low {{ background:#16a34a; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>LogSentinel Alert Report</h1>
  <p class="sub">Automated log analysis &middot; MITRE ATT&amp;CK-mapped detections &middot; HTML-escaped output</p>
  {''.join(cards)}
</div>
</body>
</html>
"""


def write_html_report(reports: list[AnalysisReport], output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(reports), encoding="utf-8")
    return path
