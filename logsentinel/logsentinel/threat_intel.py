"""Optional IP threat intelligence enrichment via AbuseIPDB and VirusTotal APIs."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .detectors import is_public_ip
from .models import Alert


def _load_dotenv_if_present() -> None:
    env_path = Path(".env")
    if not env_path.is_file():
        return
    try:
        for line in env_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, val = stripped.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
    except OSError:
        pass


def _query_abuseipdb(ip: str, api_key: str, session: Any) -> dict[str, Any] | None:
    resp = session.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": api_key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": "90"},
        timeout=8,
    )
    if resp.status_code != 200:
        return None
    data = resp.json().get("data", {})
    return {
        "abuse_confidence": int(data.get("abuseConfidenceScore", 0)),
        "total_reports": int(data.get("totalReports", 0)),
        "country": data.get("countryCode", ""),
        "isp": data.get("isp", ""),
    }


def _query_virustotal_ip(ip: str, api_key: str, session: Any) -> dict[str, Any] | None:
    resp = session.get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": api_key},
        timeout=8,
    )
    if resp.status_code != 200:
        return None
    attrs = resp.json().get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    return {
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "country": attrs.get("country", ""),
        "as_owner": attrs.get("as_owner", ""),
    }


def enrich_alerts_with_intel(
    alerts: list[Alert],
    cache_get: Any = None,
    cache_set: Any = None,
) -> list[str]:
    """Enrich unique public attacker IPs on alerts via AbuseIPDB and VirusTotal."""
    _load_dotenv_if_present()
    notes: list[str] = []

    abuse_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    vt_key = os.getenv("VT_API_KEY", "").strip()

    if not abuse_key and not vt_key:
        notes.append("No ABUSEIPDB_API_KEY or VT_API_KEY set; skipped online IP enrichment.")
        return notes

    try:
        import requests  # type: ignore[import-not-found]
    except ImportError:
        notes.append("requests not installed; skipped AbuseIPDB/VirusTotal HTTP lookups.")
        return notes

    session = requests.Session()
    ip_cache: dict[str, dict[str, Any]] = {}

    unique_ips = sorted({a.source_ip for a in alerts if is_public_ip(a.source_ip)})
    for ip in unique_ips:
        if cache_get is not None:
            cached = cache_get(ip)
            if cached:
                ip_cache[ip] = cached
                continue

        intel: dict[str, Any] = {}
        if abuse_key:
            try:
                res = _query_abuseipdb(ip, abuse_key, session)
                if res is not None:
                    intel["abuseipdb"] = res
            except Exception:
                notes.append(f"AbuseIPDB lookup failed for {ip}.")
        if vt_key:
            try:
                res = _query_virustotal_ip(ip, vt_key, session)
                if res is not None:
                    intel["virustotal"] = res
            except Exception:
                notes.append(f"VirusTotal lookup failed for {ip}.")

        if intel:
            ip_cache[ip] = intel
            if cache_set is not None:
                cache_set(ip, intel)

    for alert in alerts:
        if alert.source_ip in ip_cache:
            alert.threat_intel = ip_cache[alert.source_ip]
            abuse = alert.threat_intel.get("abuseipdb", {})
            vt = alert.threat_intel.get("virustotal", {})
            if abuse.get("abuse_confidence", 0) >= 50 or vt.get("malicious", 0) >= 3:
                alert.score = min(100, alert.score + 10)
                if alert.severity == "medium":
                    alert.severity = "high"

    return notes
