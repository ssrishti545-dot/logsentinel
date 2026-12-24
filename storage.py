"""SQLite persistence layer for scan runs, alerts, and IP threat-intel cache."""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .models import AnalysisReport

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "logsentinel.db"


class LogStore:
    """Thread-safe SQLite store for LogSentinel reports and IOC cache."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_file TEXT NOT NULL,
                    log_type TEXT NOT NULL,
                    analyzed_at TEXT NOT NULL,
                    online_enabled INTEGER NOT NULL DEFAULT 0,
                    events_parsed INTEGER NOT NULL DEFAULT 0,
                    events_skipped INTEGER NOT NULL DEFAULT 0,
                    unique_ips INTEGER NOT NULL DEFAULT 0,
                    alert_count INTEGER NOT NULL DEFAULT 0,
                    risk_score INTEGER NOT NULL DEFAULT 0,
                    verdict TEXT NOT NULL,
                    report_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ip_cache (
                    ip TEXT PRIMARY KEY,
                    intel_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_runs_id_desc ON runs(id DESC)")

    def get_cached_ip(self, ip: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT intel_json FROM ip_cache WHERE ip = ?", (ip,)).fetchone()
        if row is None:
            return None
        try:
            return json.loads(row["intel_json"])
        except Exception:
            return None

    def set_cached_ip(self, ip: str, intel: dict[str, Any]) -> None:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO ip_cache (ip, intel_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET intel_json=excluded.intel_json, updated_at=excluded.updated_at
                """,
                (ip, json.dumps(intel), now),
            )

    def save_report(self, report: AnalysisReport) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO runs (
                    source_file, log_type, analyzed_at, online_enabled,
                    events_parsed, events_skipped, unique_ips,
                    alert_count, risk_score, verdict, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.source_file,
                    report.log_type,
                    report.analyzed_at,
                    1 if report.online_enabled else 0,
                    report.events_parsed,
                    report.events_skipped,
                    report.unique_ips,
                    len(report.alerts),
                    report.risk_score,
                    report.verdict,
                    json.dumps(report.to_dict()),
                ),
            )
            return int(cur.lastrowid or 0)

    def list_runs(self, limit: int = 50, log_type: str = "", verdict: str = "") -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if log_type in {"auth", "web", "windows"}:
            clauses.append("log_type = ?")
            params.append(log_type)
        if verdict.upper() in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            clauses.append("verdict = ?")
            params.append(verdict.upper())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT id, source_file, log_type, analyzed_at, online_enabled,
                   events_parsed, events_skipped, unique_ips,
                   alert_count, risk_score, verdict
            FROM runs
            {where}
            ORDER BY id DESC
            LIMIT ?
        """
        params.append(max(1, min(limit, 200)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [{**dict(r), "online_enabled": bool(r["online_enabled"])} for r in rows]

    def get_run(self, run_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT id, report_json FROM runs WHERE id = ?", (run_id,)).fetchone()
        if row is None:
            return None
        data = json.loads(row["report_json"])
        data["id"] = int(row["id"])
        return data

    def delete_run(self, run_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM runs WHERE id = ?", (run_id,))
            return cur.rowcount > 0

    def clear_all(self) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM runs")
            return cur.rowcount

    def list_alerts(self, severity: str = "", query: str = "", limit: int = 200) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT id, source_file, report_json FROM runs ORDER BY id DESC").fetchall()

        sev_filter = severity.lower().strip()
        q_lower = query.lower().strip()
        out: list[dict[str, Any]] = []

        for row in rows:
            try:
                rep = json.loads(row["report_json"])
            except Exception:
                continue
            for alert in rep.get("alerts", []):
                if sev_filter and str(alert.get("severity", "")).lower() != sev_filter:
                    continue
                if q_lower:
                    hay = " ".join(
                        str(alert.get(k, ""))
                        for k in ("rule_id", "title", "source_ip", "username", "mitre_id", "description")
                    ).lower()
                    if q_lower not in hay and q_lower not in str(row["source_file"]).lower():
                        continue
                out.append({**alert, "run_id": int(row["id"]), "source_file": row["source_file"]})
                if len(out) >= limit:
                    return out
        return out

    def get_stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute("SELECT events_parsed, alert_count, report_json FROM runs").fetchall()

        total_runs = len(rows)
        total_events = 0
        total_alerts = 0
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        rule_counter: Counter[str] = Counter()
        rule_titles: dict[str, str] = {}
        mitre_counter: Counter[str] = Counter()
        ip_counter: Counter[str] = Counter()

        for row in rows:
            total_events += int(row["events_parsed"])
            total_alerts += int(row["alert_count"])
            try:
                rep = json.loads(row["report_json"])
            except Exception:
                continue
            for alert in rep.get("alerts", []):
                sev = str(alert.get("severity", "low")).lower()
                if sev in sev_counts:
                    sev_counts[sev] += 1
                rid = str(alert.get("rule_id", ""))
                if rid:
                    rule_counter[rid] += 1
                    rule_titles.setdefault(rid, str(alert.get("title", rid)))
                mid = str(alert.get("mitre_id", ""))
                if mid:
                    mitre_counter[mid] += 1
                ip = str(alert.get("source_ip", ""))
                if ip:
                    ip_counter[ip] += int(alert.get("count", 1))

        return {
            "total_runs": total_runs,
            "total_events": total_events,
            "total_alerts": total_alerts,
            "critical_high": sev_counts["critical"] + sev_counts["high"],
            "severity_counts": sev_counts,
            "top_rules": [
                {"rule_id": rid, "count": cnt, "title": rule_titles.get(rid, rid)}
                for rid, cnt in rule_counter.most_common(6)
            ],
            "top_mitre": [{"mitre_id": m, "count": c} for m, c in mitre_counter.most_common(6)],
            "top_ips": [{"ip": ip, "hits": c} for ip, c in ip_counter.most_common(6)],
        }
