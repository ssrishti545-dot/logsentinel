"""Detection engineering rules mapped to MITRE ATT&CK techniques."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import defaultdict
from datetime import datetime
from urllib.parse import unquote_plus

from .models import Alert, LogEvent

# Web attack signature patterns (run against URL-decoded request path + query)
_SQLI_PATTERNS = [
    re.compile(r"\bunion\b[\s/*+]+\bselect\b", re.I),
    re.compile(r"(?:'|%27|\"|\b)\s*(?:or|and)\s+(?:'?\d+'?\s*=\s*'?\d+'?|true\b)", re.I),
    re.compile(r"\b(?:information_schema|pg_sleep|benchmark\s*\(|sleep\s*\()", re.I),
    re.compile(r";\s*(?:drop|delete|insert|update|alter)\s+", re.I),
    re.compile(r"(?:--|#|/\*!)", re.I),
]
_XSS_PATTERNS = [
    re.compile(r"<\s*script\b", re.I),
    re.compile(r"javascript\s*:", re.I),
    re.compile(r"\bon(?:error|load|mouseover|focus|click)\s*=", re.I),
    re.compile(r"<\s*(?:svg|iframe|img)\b[^>]*(?:onload|onerror|src\s*=\s*javascript)", re.I),
    re.compile(r"\b(?:alert|prompt|confirm)\s*\(", re.I),
]
_LFI_PATTERNS = [
    re.compile(r"(?:\.\./|\.\.\\){2,}", re.I),
    re.compile(r"(?:/etc/passwd|/etc/shadow|/proc/self/environ|windows[/\\]win\.ini|boot\.ini)", re.I),
]
_CMDI_PATTERNS = [
    re.compile(r"(?:;|\||&&|\$\()\s*(?:cat|id|whoami|uname|curl|wget|nc|bash|sh)\b", re.I),
]
_SCANNER_UA_RE = re.compile(
    r"\b(sqlmap|nikto|nmap|gobuster|dirb|dirbuster|ffuf|wfuzz|acunetix|nessus|masscan|nuclei|hydra)\b",
    re.I,
)
_SENSITIVE_PROBE_RE = re.compile(
    r"(?:/\.env|/\.git/|/wp-admin|/wp-login\.php|/phpmyadmin|/actuator|/admin/config|/backup\.zip)",
    re.I,
)

# Built-in offline sample city coordinates (by documentation IP prefixes or CSV country/lat/lon)
# Real RFC 5737 test ranges are mapped so impossible-travel detection works out-of-the-box offline.
_BUILTIN_GEO_PREFIXES: list[tuple[str, str, float, float]] = [
    ("198.51.100.", "US-East (New York)", 40.7128, -74.0060),
    ("203.0.113.", "IN (Bengaluru)", 12.9716, 77.5946),
    ("192.0.2.", "GB (London)", 51.5072, -0.1276),
    ("185.220.101.", "DE (Frankfurt)", 50.1109, 8.6821),
    ("45.33.32.", "US-West (Fremont)", 37.5485, -121.9886),
    ("91.189.91.", "GB (London)", 51.5072, -0.1276),
]

_COUNTRY_COORDS: dict[str, tuple[float, float]] = {
    "US": (39.8283, -98.5795),
    "IN": (20.5937, 78.9629),
    "GB": (55.3781, -3.4360),
    "UK": (55.3781, -3.4360),
    "DE": (51.1657, 10.4515),
    "RU": (61.5240, 105.3188),
    "CN": (35.8617, 104.1954),
    "JP": (36.2048, 138.2529),
    "SG": (1.3521, 103.8198),
    "AU": (-25.2744, 133.7751),
    "BR": (-14.2350, -51.9253),
    "NL": (52.1326, 5.2913),
    "FR": (46.2276, 2.2137),
}


_RFC5737_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def is_public_ip(ip_str: str) -> bool:
    """Return True only for globally routable public IPs (safe for external API calls)."""
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
        return bool(ip.is_global)
    except ValueError:
        return False


def _is_external_for_detection(ip_str: str) -> bool:
    """Treat real public IPs and RFC 5737 documentation/test IPs as external."""
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_global:
            return True
        return any(ip in net for net in _RFC5737_NETS)
    except ValueError:
        return False


def _parse_ts(ts: str) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlam = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlam / 2) ** 2
    return r * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def _resolve_geo(ev: LogEvent) -> tuple[str, float, float] | None:
    if ev.lat is not None and ev.lon is not None:
        return (ev.country or f"{ev.lat:.2f},{ev.lon:.2f}", ev.lat, ev.lon)
    if ev.country and ev.country.upper() in _COUNTRY_COORDS:
        lat, lon = _COUNTRY_COORDS[ev.country.upper()]
        return (ev.country.upper(), lat, lon)
    if ev.source_ip:
        for prefix, label, lat, lon in _BUILTIN_GEO_PREFIXES:
            if ev.source_ip.startswith(prefix):
                return (label, lat, lon)
    return None


def _detect_impossible_travel(events: list[LogEvent]) -> list[Alert]:
    """Flag users with successful logins from far-apart locations in a short window."""
    alerts: list[Alert] = []
    by_user: dict[str, list[tuple[datetime, str, float, float, LogEvent]]] = defaultdict(list)

    for ev in events:
        if ev.status != "success" or ev.action not in {"ssh_accepted", "win_4624"}:
            continue
        if not ev.username or not ev.source_ip:
            continue
        dt = _parse_ts(ev.timestamp)
        geo = _resolve_geo(ev)
        if dt is None or geo is None:
            continue
        label, lat, lon = geo
        by_user[ev.username.lower()].append((dt, label, lat, lon, ev))

    for user, entries in by_user.items():
        entries.sort(key=lambda item: item[0])
        for prev, curr in zip(entries, entries[1:]):
            dt1, loc1, lat1, lon1, ev1 = prev
            dt2, loc2, lat2, lon2, ev2 = curr
            if ev1.source_ip == ev2.source_ip:
                continue
            hours = max((dt2 - dt1).total_seconds() / 3600.0, 0.01)
            dist_km = _haversine_km(lat1, lon1, lat2, lon2)
            speed_kmh = dist_km / hours
            if dist_km >= 800 and speed_kmh >= 900:
                alerts.append(
                    Alert(
                        rule_id="AUTH-IMPOSSIBLE-TRAVEL",
                        title=f"Impossible-travel login for user '{user}' ({int(dist_km)} km)",
                        severity="critical",
                        score=90,
                        mitre_id="T1078",
                        mitre_tactic="Initial Access",
                        log_type=ev2.log_type,
                        source_ip=ev2.source_ip,
                        username=ev2.username,
                        count=2,
                        first_seen=ev1.timestamp,
                        last_seen=ev2.timestamp,
                        description=(
                            f"User logged in from {loc1} ({ev1.source_ip}) and {loc2} "
                            f"({ev2.source_ip}) within {hours:.2f}h (~{int(speed_kmh)} km/h)."
                        ),
                        evidence=[ev1.raw[:220], ev2.raw[:220]],
                    )
                )
    return alerts


def _detect_auth_rules(events: list[LogEvent]) -> list[Alert]:
    alerts: list[Alert] = []
    fails_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    users_by_ip: dict[str, set[str]] = defaultdict(set)
    success_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    fw_ports_by_ip: dict[str, set[str]] = defaultdict(set)
    fw_events_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    sudo_fails_by_user: dict[str, list[LogEvent]] = defaultdict(list)

    for ev in events:
        if ev.action in {"ssh_failed", "ssh_invalid_user"} and ev.source_ip:
            fails_by_ip[ev.source_ip].append(ev)
            if ev.username:
                users_by_ip[ev.source_ip].add(ev.username)
        elif ev.action == "ssh_accepted" and ev.source_ip:
            success_by_ip[ev.source_ip].append(ev)
        elif ev.action == "fw_blocked" and ev.source_ip:
            fw_ports_by_ip[ev.source_ip].add(ev.extra.get("dst_port", ev.target))
            fw_events_by_ip[ev.source_ip].append(ev)
        elif ev.action == "sudo_failed" and ev.username:
            sudo_fails_by_user[ev.username].append(ev)

    for ip, evs in fails_by_ip.items():
        first_ts = evs[0].timestamp
        last_ts = evs[-1].timestamp
        if len(evs) >= 5:
            alerts.append(
                Alert(
                    rule_id="SSH-BRUTE-FORCE",
                    title=f"SSH brute-force attack from {ip} ({len(evs)} failures)",
                    severity="high",
                    score=75,
                    mitre_id="T1110.001",
                    mitre_tactic="Credential Access",
                    log_type="auth",
                    source_ip=ip,
                    count=len(evs),
                    first_seen=first_ts,
                    last_seen=last_ts,
                    description=f"Detected {len(evs)} failed SSH auth attempts targeting accounts.",
                    evidence=[e.raw[:220] for e in evs[:4]],
                )
            )
        distinct_users = users_by_ip[ip]
        if len(distinct_users) >= 4:
            alerts.append(
                Alert(
                    rule_id="SSH-PASSWORD-SPRAY",
                    title=f"SSH password spraying from {ip} ({len(distinct_users)} usernames)",
                    severity="high",
                    score=72,
                    mitre_id="T1110.003",
                    mitre_tactic="Credential Access",
                    log_type="auth",
                    source_ip=ip,
                    count=len(distinct_users),
                    first_seen=first_ts,
                    last_seen=last_ts,
                    description=f"Targeted accounts: {', '.join(sorted(distinct_users)[:8])}.",
                    evidence=[e.raw[:220] for e in evs[:3]],
                )
            )
        # Compromise indicator: repeated failures followed by successful login!
        if len(evs) >= 4 and ip in success_by_ip:
            succ = success_by_ip[ip][0]
            alerts.append(
                Alert(
                    rule_id="SSH-BRUTE-SUCCESS",
                    title=f"Successful SSH login after brute-force from {ip}",
                    severity="critical",
                    score=95,
                    mitre_id="T1078",
                    mitre_tactic="Initial Access",
                    log_type="auth",
                    source_ip=ip,
                    username=succ.username,
                    count=len(evs) + 1,
                    first_seen=first_ts,
                    last_seen=succ.timestamp,
                    description=(
                        f"User '{succ.username}' logged in from {ip} after {len(evs)} failed "
                        "attempts. Possible account compromise!"
                    ),
                    evidence=[evs[-1].raw[:220], succ.raw[:220]],
                )
            )

    for ip, ports in fw_ports_by_ip.items():
        if len(ports) >= 5:
            evs = fw_events_by_ip[ip]
            alerts.append(
                Alert(
                    rule_id="NET-PORT-SCAN",
                    title=f"Port scan detected from {ip} ({len(ports)} distinct ports)",
                    severity="medium",
                    score=55,
                    mitre_id="T1595.001",
                    mitre_tactic="Reconnaissance",
                    log_type="auth",
                    source_ip=ip,
                    count=len(evs),
                    first_seen=evs[0].timestamp,
                    last_seen=evs[-1].timestamp,
                    description=f"Probed ports: {', '.join(sorted(ports)[:12])}.",
                    evidence=[e.raw[:220] for e in evs[:4]],
                )
            )

    for user, evs in sudo_fails_by_user.items():
        alerts.append(
            Alert(
                rule_id="AUTH-SUDO-FAIL",
                title=f"Repeated sudo password failures for '{user}'",
                severity="medium",
                score=50,
                mitre_id="T1548.003",
                mitre_tactic="Privilege Escalation",
                log_type="auth",
                username=user,
                count=len(evs),
                first_seen=evs[0].timestamp,
                last_seen=evs[-1].timestamp,
                description="User failed sudo authentication; verify authorized admin activity.",
                evidence=[e.raw[:220] for e in evs[:3]],
            )
        )

    alerts.extend(_detect_impossible_travel(events))
    return alerts


def _detect_web_rules(events: list[LogEvent]) -> list[Alert]:
    alerts: list[Alert] = []
    sqli_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    xss_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    lfi_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    cmdi_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    scanner_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    errors_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    sensitive_by_ip: dict[str, list[LogEvent]] = defaultdict(list)

    for ev in events:
        if not ev.source_ip:
            continue
        decoded_path = unquote_plus(ev.target)
        if any(p.search(decoded_path) for p in _SQLI_PATTERNS):
            sqli_by_ip[ev.source_ip].append(ev)
        if any(p.search(decoded_path) for p in _XSS_PATTERNS):
            xss_by_ip[ev.source_ip].append(ev)
        if any(p.search(decoded_path) for p in _LFI_PATTERNS):
            lfi_by_ip[ev.source_ip].append(ev)
        if any(p.search(decoded_path) for p in _CMDI_PATTERNS):
            cmdi_by_ip[ev.source_ip].append(ev)
        if ev.user_agent and _SCANNER_UA_RE.search(ev.user_agent):
            scanner_by_ip[ev.source_ip].append(ev)
        if ev.status in {"401", "403", "404"}:
            errors_by_ip[ev.source_ip].append(ev)
        if _SENSITIVE_PROBE_RE.search(decoded_path):
            sensitive_by_ip[ev.source_ip].append(ev)

    def _emit(
        bucket: dict[str, list[LogEvent]],
        rule_id: str,
        title_fmt: str,
        severity: str,
        score: int,
        mitre_id: str,
        tactic: str,
        desc: str,
        min_count: int = 1,
    ) -> None:
        for ip, evs in bucket.items():
            if len(evs) < min_count:
                continue
            alerts.append(
                Alert(
                    rule_id=rule_id,
                    title=title_fmt.format(ip=ip, n=len(evs)),
                    severity=severity,
                    score=score,
                    mitre_id=mitre_id,
                    mitre_tactic=tactic,
                    log_type="web",
                    source_ip=ip,
                    count=len(evs),
                    first_seen=evs[0].timestamp,
                    last_seen=evs[-1].timestamp,
                    description=desc,
                    evidence=[e.raw[:220] for e in evs[:4]],
                )
            )

    _emit(
        sqli_by_ip,
        "WEB-SQLI",
        "SQL injection payload detected from {ip} ({n} hits)",
        "critical",
        90,
        "T1190",
        "Initial Access",
        "URL-decoded request contained SQL injection syntax (e.g., UNION SELECT, OR 1=1).",
    )
    _emit(
        cmdi_by_ip,
        "WEB-CMDI",
        "Command injection attempt from {ip} ({n} hits)",
        "critical",
        92,
        "T1059",
        "Execution",
        "Request parameters contained OS command chaining/execution indicators.",
    )
    _emit(
        lfi_by_ip,
        "WEB-LFI",
        "Path traversal / LFI probe from {ip} ({n} hits)",
        "high",
        78,
        "T1083",
        "Discovery",
        "Attempted directory traversal or sensitive system file access.",
    )
    _emit(
        xss_by_ip,
        "WEB-XSS",
        "Cross-site scripting (XSS) attempt from {ip} ({n} hits)",
        "high",
        72,
        "T1190",
        "Initial Access",
        "Request contained embedded JavaScript or HTML event-handler payload.",
    )
    _emit(
        scanner_by_ip,
        "WEB-SCANNER-UA",
        "Automated attack scanner User-Agent from {ip} ({n} hits)",
        "medium",
        58,
        "T1595.002",
        "Reconnaissance",
        "Traffic originated from a known security scanning or brute-force tool.",
    )
    _emit(
        sensitive_by_ip,
        "WEB-SENSITIVE-PROBE",
        "Sensitive file/admin path probing from {ip} ({n} hits)",
        "medium",
        55,
        "T1595.003",
        "Reconnaissance",
        "IP probed exposed config, backup, VCS (.git), or admin endpoints.",
        min_count=2,
    )
    _emit(
        errors_by_ip,
        "WEB-DIR-SCAN",
        "High 4xx error burst / directory scan from {ip} ({n} errors)",
        "medium",
        52,
        "T1595.003",
        "Reconnaissance",
        "Sustained 401/403/404 responses suggest automated path or asset enumeration.",
        min_count=8,
    )
    return alerts


def _detect_windows_rules(events: list[LogEvent]) -> list[Alert]:
    alerts: list[Alert] = []
    fails_by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    lockouts_by_user: dict[str, list[LogEvent]] = defaultdict(list)
    new_users: list[LogEvent] = []
    priv_logons_by_ip: dict[str, list[LogEvent]] = defaultdict(list)

    for ev in events:
        eid = ev.extra.get("event_id", "")
        if eid == "4625" and ev.source_ip:
            fails_by_ip[ev.source_ip].append(ev)
        elif eid == "4740" and ev.username:
            lockouts_by_user[ev.username].append(ev)
        elif eid == "4720":
            new_users.append(ev)
        elif eid == "4672" and ev.source_ip and _is_external_for_detection(ev.source_ip):
            priv_logons_by_ip[ev.source_ip].append(ev)

    for ip, evs in fails_by_ip.items():
        if len(evs) >= 4:
            alerts.append(
                Alert(
                    rule_id="WIN-4625-BRUTE",
                    title=f"Windows failed logon burst (4625) from {ip} ({len(evs)} attempts)",
                    severity="high",
                    score=76,
                    mitre_id="T1110.001",
                    mitre_tactic="Credential Access",
                    log_type="windows",
                    source_ip=ip,
                    count=len(evs),
                    first_seen=evs[0].timestamp,
                    last_seen=evs[-1].timestamp,
                    description="Multiple failed Windows authentication events from the same source IP.",
                    evidence=[e.raw[:220] for e in evs[:4]],
                )
            )

    for user, evs in lockouts_by_user.items():
        alerts.append(
            Alert(
                rule_id="WIN-4740-LOCKOUT",
                title=f"Account lockout (4740) triggered for '{user}'",
                severity="medium",
                score=56,
                mitre_id="T1110",
                mitre_tactic="Credential Access",
                log_type="windows",
                username=user,
                count=len(evs),
                first_seen=evs[0].timestamp,
                last_seen=evs[-1].timestamp,
                description="Account was locked out after excessive failed logon attempts.",
                evidence=[e.raw[:220] for e in evs[:3]],
            )
        )

    for ev in new_users:
        alerts.append(
            Alert(
                rule_id="WIN-4720-NEW-USER",
                title=f"New local/domain account created (4720): '{ev.username or 'unknown'}'",
                severity="high",
                score=70,
                mitre_id="T1136.001",
                mitre_tactic="Persistence",
                log_type="windows",
                username=ev.username,
                source_ip=ev.source_ip,
                count=1,
                first_seen=ev.timestamp,
                last_seen=ev.timestamp,
                description="Verify that new account creation was approved via change management.",
                evidence=[ev.raw[:220]],
            )
        )

    for ip, evs in priv_logons_by_ip.items():
        alerts.append(
            Alert(
                rule_id="WIN-4672-PUBLIC-PRIV",
                title=f"Special privileges assigned (4672) from external IP {ip}",
                severity="high",
                score=78,
                mitre_id="T1078.002",
                mitre_tactic="Privilege Escalation",
                log_type="windows",
                source_ip=ip,
                username=evs[0].username,
                count=len(evs),
                first_seen=evs[0].timestamp,
                last_seen=evs[-1].timestamp,
                description="Privileged Windows logon originated from a public IP address.",
                evidence=[e.raw[:220] for e in evs[:3]],
            )
        )

    alerts.extend(_detect_impossible_travel(events))
    return alerts


def run_detections(log_type: str, events: list[LogEvent]) -> list[Alert]:
    """Dispatch parsed events to the appropriate detection rules."""
    if log_type == "web":
        alerts = _detect_web_rules(events)
    elif log_type == "windows":
        alerts = _detect_windows_rules(events)
    else:
        alerts = _detect_auth_rules(events)

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(alerts, key=lambda a: (sev_rank.get(a.severity, 9), -a.score, -a.count))
