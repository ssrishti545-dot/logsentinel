"""Data models for normalized log events, alerts, and analysis reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class LogEvent:
    """Normalized representation of a single parsed log line."""

    log_type: str  # "auth", "web", "windows"
    timestamp: str  # ISO-8601 UTC string when parsed, else ""
    source_ip: str = ""
    username: str = ""
    action: str = ""  # e.g., ssh_failed, ssh_accepted, http_request, win_4625
    status: str = ""  # e.g., HTTP status code or success/fail
    target: str = ""  # URL path, service, computer, or process
    user_agent: str = ""
    country: str = ""
    lat: float | None = None
    lon: float | None = None
    raw: str = ""
    line_no: int = 0
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class Alert:
    """A security detection alert with MITRE ATT&CK mapping and evidence."""

    rule_id: str
    title: str
    severity: str  # "low", "medium", "high", "critical"
    score: int  # 0-100 contribution/severity score
    mitre_id: str  # e.g., "T1110.001"
    mitre_tactic: str  # e.g., "Credential Access"
    log_type: str
    source_ip: str = ""
    username: str = ""
    count: int = 1
    first_seen: str = ""
    last_seen: str = ""
    description: str = ""
    evidence: list[str] = field(default_factory=list)
    threat_intel: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AnalysisReport:
    """Complete analysis report for a log file or pasted batch."""

    source_file: str
    log_type: str
    analyzed_at: str
    online_enabled: bool
    events_parsed: int
    events_skipped: int
    unique_ips: int
    risk_score: int
    verdict: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    alerts: list[Alert] = field(default_factory=list)
    top_ips: list[dict[str, Any]] = field(default_factory=list)
    intel_notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
