"""Parsers for Linux auth.log, Apache/Nginx access logs, and Windows Event CSVs."""

from __future__ import annotations

import csv
import io
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any

from .models import LogEvent

# Linux auth.log (classic syslog timestamp OR ISO-8601 timestamp)
_AUTH_LINE_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)"
    r"|(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))"
    r"\s+(?P<host>\S+)\s+(?P<proc>[^\[:]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_SSH_FAILED_RE = re.compile(
    r"Failed\s+(?:password|publickey|keyboard-interactive/pam)\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)"
    r"(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_SSH_INVALID_USER_RE = re.compile(
    r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?:password|publickey|keyboard-interactive/pam)\s+for\s+"
    r"(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_SUDO_CMD_RE = re.compile(
    r"(?P<user>\S+)\s*:\s*.*COMMAND=(?P<cmd>.+)$"
)
_SUDO_FAIL_RE = re.compile(
    r"(?P<user>\S+)\s*:\s*\d+\s+incorrect password attempts?",
    re.IGNORECASE,
)
_PORT_SCAN_SYN_RE = re.compile(
    r"(?:SRC|from)[= ](?P<ip>\d{1,3}(?:\.\d{1,3}){3}).*?(?:DPT|port)[= ](?P<port>\d+)",
    re.IGNORECASE,
)

# Apache / Nginx Combined (or Common) Access Log
_WEB_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+(?P<proto>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


def _valid_ip(candidate: str) -> str:
    cleaned = candidate.strip()
    if not cleaned or cleaned in {"-", "::", "0.0.0.0"}:
        return ""
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return ""


def _parse_auth_ts(raw_ts: str, default_year: int | None = None) -> str:
    ts = raw_ts.strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}", ts):
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
        except ValueError:
            return ts
    year = default_year or datetime.now(timezone.utc).year
    try:
        dt = datetime.strptime(f"{year} {ts}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        return dt.isoformat(timespec="seconds")
    except ValueError:
        return ts


def _parse_web_ts(raw_ts: str) -> str:
    try:
        dt = datetime.strptime(raw_ts.strip(), "%d/%b/%Y:%H:%M:%S %z")
        return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
    except ValueError:
        return raw_ts.strip()


def _parse_generic_ts(raw_ts: str) -> str:
    text = raw_ts.strip()
    if not text:
        return ""
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M:%SZ",
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y %I:%M:%S %p",
        "%d-%m-%Y %H:%M:%S",
    ):
        try:
            dt = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
            return dt.isoformat(timespec="seconds")
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
    except ValueError:
        return text


def detect_log_type(text: str, hint: str = "auto") -> str:
    """Detect whether log content is 'auth', 'web', or 'windows'."""
    norm = hint.strip().lower()
    if norm in {"auth", "web", "windows"}:
        return norm

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()][:25]
    if not lines:
        return "auth"

    first_lower = lines[0].lower()
    if "," in lines[0] and any(
        tok in first_lower for tok in ("eventid", "event_id", "event id", "timecreated", "timestamp")
    ):
        return "windows"

    web_hits = sum(1 for ln in lines if _WEB_LOG_RE.match(ln))
    auth_hits = sum(1 for ln in lines if _AUTH_LINE_RE.match(ln))
    if web_hits >= auth_hits and web_hits > 0:
        return "web"
    return "auth"


def parse_auth_log(text: str) -> tuple[list[LogEvent], int]:
    """Parse Linux syslog/auth.log entries into normalized LogEvent records."""
    events: list[LogEvent] = []
    skipped = 0
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        match = _AUTH_LINE_RE.match(stripped)
        if not match:
            skipped += 1
            continue
        ts = _parse_auth_ts(match.group("ts"))
        proc = match.group("proc").strip().lower()
        msg = match.group("msg").strip()

        if m := _SSH_FAILED_RE.search(msg):
            events.append(
                LogEvent(
                    log_type="auth",
                    timestamp=ts,
                    source_ip=_valid_ip(m.group("ip")),
                    username=m.group("user"),
                    action="ssh_failed",
                    status="fail",
                    target="sshd",
                    raw=stripped,
                    line_no=idx,
                    extra={"port": m.group("port") or ""},
                )
            )
        elif m := _SSH_INVALID_USER_RE.search(msg):
            events.append(
                LogEvent(
                    log_type="auth",
                    timestamp=ts,
                    source_ip=_valid_ip(m.group("ip")),
                    username=m.group("user"),
                    action="ssh_invalid_user",
                    status="fail",
                    target="sshd",
                    raw=stripped,
                    line_no=idx,
                    extra={"port": m.group("port") or ""},
                )
            )
        elif m := _SSH_ACCEPTED_RE.search(msg):
            events.append(
                LogEvent(
                    log_type="auth",
                    timestamp=ts,
                    source_ip=_valid_ip(m.group("ip")),
                    username=m.group("user"),
                    action="ssh_accepted",
                    status="success",
                    target="sshd",
                    raw=stripped,
                    line_no=idx,
                    extra={"port": m.group("port") or ""},
                )
            )
        elif "sudo" in proc and (m := _SUDO_FAIL_RE.search(msg)):
            events.append(
                LogEvent(
                    log_type="auth",
                    timestamp=ts,
                    username=m.group("user"),
                    action="sudo_failed",
                    status="fail",
                    target="sudo",
                    raw=stripped,
                    line_no=idx,
                )
            )
        elif "sudo" in proc and (m := _SUDO_CMD_RE.search(msg)):
            events.append(
                LogEvent(
                    log_type="auth",
                    timestamp=ts,
                    username=m.group("user"),
                    action="sudo_command",
                    status="success",
                    target=m.group("cmd").strip(),
                    raw=stripped,
                    line_no=idx,
                )
            )
        elif ("ufw" in msg.lower() or "iptables" in msg.lower() or "kernel" in proc) and (
            m := _PORT_SCAN_SYN_RE.search(msg)
        ):
            events.append(
                LogEvent(
                    log_type="auth",
                    timestamp=ts,
                    source_ip=_valid_ip(m.group("ip")),
                    action="fw_blocked",
                    status="blocked",
                    target=f"port:{m.group('port')}",
                    raw=stripped,
                    line_no=idx,
                    extra={"dst_port": m.group("port")},
                )
            )
        else:
            skipped += 1

    return events, skipped


def parse_web_log(text: str) -> tuple[list[LogEvent], int]:
    """Parse Apache/Nginx access log lines into normalized LogEvent records."""
    events: list[LogEvent] = []
    skipped = 0
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        match = _WEB_LOG_RE.match(stripped)
        if not match:
            skipped += 1
            continue
        events.append(
            LogEvent(
                log_type="web",
                timestamp=_parse_web_ts(match.group("ts")),
                source_ip=_valid_ip(match.group("ip")),
                username="" if match.group("user") == "-" else match.group("user"),
                action="http_request",
                status=match.group("status"),
                target=match.group("path"),
                user_agent=match.group("ua") or "",
                raw=stripped,
                line_no=idx,
                extra={
                    "method": match.group("method"),
                    "bytes": match.group("bytes"),
                    "referrer": match.group("ref") or "",
                },
            )
        )
    return events, skipped


def _pick(row: dict[str, Any], *keys: str) -> str:
    lowered = {str(k).strip().lower(): str(v or "").strip() for k, v in row.items() if k}
    for k in keys:
        if k.lower() in lowered and lowered[k.lower()]:
            return lowered[k.lower()]
    return ""


def parse_windows_csv(text: str) -> tuple[list[LogEvent], int]:
    """Parse exported Windows Security Event CSV rows into normalized LogEvent records."""
    events: list[LogEvent] = []
    skipped = 0
    reader = csv.DictReader(io.StringIO(text.strip()))
    if not reader.fieldnames:
        return [], 1

    for idx, row in enumerate(reader, start=2):
        event_id = _pick(row, "EventID", "Event ID", "event_id", "Id")
        if not event_id:
            skipped += 1
            continue
        ts_raw = _pick(row, "TimeCreated", "Timestamp", "Date and Time", "time")
        ip_raw = _pick(row, "IpAddress", "SourceIP", "Source IP", "ClientIP", "source_ip")
        user = _pick(row, "TargetUserName", "Username", "Account", "SubjectUserName", "user")
        computer = _pick(row, "Computer", "Hostname", "Host", "Machine")
        country = _pick(row, "Country", "GeoCountry", "country")
        process = _pick(row, "NewProcessName", "ProcessName", "CommandLine", "Process", "Message")
        logon_type = _pick(row, "LogonType", "logon_type")

        lat_str = _pick(row, "Latitude", "Lat", "lat")
        lon_str = _pick(row, "Longitude", "Lon", "lon")
        lat = float(lat_str) if lat_str else None
        lon = float(lon_str) if lon_str else None

        action = f"win_{event_id}"
        status = "fail" if event_id in {"4625", "4740"} else "success"
        raw = f"EventID={event_id} User={user} IP={ip_raw} Host={computer} {process}".strip()

        events.append(
            LogEvent(
                log_type="windows",
                timestamp=_parse_generic_ts(ts_raw),
                source_ip=_valid_ip(ip_raw),
                username=user,
                action=action,
                status=status,
                target=process or computer,
                country=country,
                lat=lat,
                lon=lon,
                raw=raw,
                line_no=idx,
                extra={"event_id": event_id, "computer": computer, "logon_type": logon_type},
            )
        )
    return events, skipped


def parse_logs(text: str, log_type: str = "auto") -> tuple[str, list[LogEvent], int]:
    """Auto-detect format if needed and return (resolved_type, events, skipped_count)."""
    resolved = detect_log_type(text, hint=log_type)
    if resolved == "web":
        events, skipped = parse_web_log(text)
    elif resolved == "windows":
        events, skipped = parse_windows_csv(text)
    else:
        events, skipped = parse_auth_log(text)
    return resolved, events, skipped
