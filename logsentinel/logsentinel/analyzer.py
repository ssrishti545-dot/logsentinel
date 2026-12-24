"""Orchestration pipeline for parsing logs, detecting threats, and scoring runs."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .detectors import run_detections
from .models import Alert, AnalysisReport
from .parsers import parse_logs
from .threat_intel import enrich_alerts_with_intel


def _verdict_from_score(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 55:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def _compute_run_risk(alerts: list[Alert]) -> tuple[int, str]:
    if not alerts:
        return 0, "LOW"
    # Weighted blend: peak alert severity + incremental bonus for additional distinct detections.
    peak = max(a.score for a in alerts)
    bonus = min(20, (len(alerts) - 1) * 5)
    score = min(100, peak + bonus)
    return score, _verdict_from_score(score)


def _summarize_top_ips(events: list[Any], alerts: list[Alert]) -> list[dict[str, Any]]:
    req_counts: Counter[str] = Counter(e.source_ip for e in events if e.source_ip)
    alert_counts: Counter[str] = Counter(a.source_ip for a in alerts if a.source_ip)
    intel_map: dict[str, dict[str, Any]] = {}
    for a in alerts:
        if a.source_ip and a.threat_intel:
            intel_map[a.source_ip] = a.threat_intel

    ips = set(req_counts) | set(alert_counts)
    ranked = sorted(ips, key=lambda ip: (alert_counts[ip], req_counts[ip]), reverse=True)[:10]
    return [
        {
            "ip": ip,
            "events": req_counts[ip],
            "alerts": alert_counts[ip],
            "threat_intel": intel_map.get(ip, {}),
        }
        for ip in ranked
    ]


def analyze_log_text(
    text: str,
    source_name: str = "<memory>",
    log_type: str = "auto",
    online: bool = False,
    cache_get: Any = None,
    cache_set: Any = None,
) -> AnalysisReport:
    """Parse raw log text, run detection rules, optionally enrich IPs, and build report."""
    resolved_type, events, skipped = parse_logs(text, log_type=log_type)
    alerts = run_detections(resolved_type, events)

    intel_notes: list[str] = []
    if online and alerts:
        intel_notes = enrich_alerts_with_intel(alerts, cache_get=cache_get, cache_set=cache_set)

    score, verdict = _compute_run_risk(alerts)
    unique_ips = len({e.source_ip for e in events if e.source_ip})

    return AnalysisReport(
        source_file=source_name,
        log_type=resolved_type,
        analyzed_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        online_enabled=online,
        events_parsed=len(events),
        events_skipped=skipped,
        unique_ips=unique_ips,
        risk_score=score,
        verdict=verdict,
        alerts=alerts,
        top_ips=_summarize_top_ips(events, alerts),
        intel_notes=intel_notes,
    )


def analyze_log_file(
    path: str | Path,
    log_type: str = "auto",
    online: bool = False,
    cache_get: Any = None,
    cache_set: Any = None,
) -> AnalysisReport:
    """Read a log file from disk and return an AnalysisReport."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8", errors="replace")
    return analyze_log_text(
        text,
        source_name=str(file_path),
        log_type=log_type,
        online=online,
        cache_get=cache_get,
        cache_set=cache_set,
    )
