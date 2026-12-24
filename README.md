# LogSentinel — Automated Log Analyzer & Threat Detector

[![CI](https://github.com/ssrishti545-dot/logsentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/ssrishti545-dot/logsentinel/actions)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)

**LogSentinel** is a lightweight, MITRE ATT&CK-mapped log analyzer and SOC detection dashboard built in Python. It parses **Linux `auth.log`**, **Apache/Nginx access logs**, and **Windows Security Event CSVs**, flags real-world attack patterns, caches **AbuseIPDB / VirusTotal** IP reputation lookups in SQLite, exports **HTML/JSON alert reports**, and ships with a dark-mode interactive web console.

> **Zero required dependencies:** Core parsing, detection rules, SQLite persistence, HTML/JSON reports, and the web dashboard run on the Python standard library alone.

---

## Detections & MITRE ATT&CK Mapping

| Log Type | Rule ID | Detection | MITRE | Severity |
|---|---|---|---|---|
| `auth.log` | `SSH-BRUTE-SUCCESS` | Successful SSH login after repeated failures | `T1078` | CRITICAL |
| `auth.log` | `SSH-BRUTE-FORCE` | Burst of failed SSH logins from one IP | `T1110.001` | HIGH |
| `auth.log` | `SSH-PASSWORD-SPRAY` | One IP targeting many distinct usernames | `T1110.003` | HIGH |
| `auth.log` | `NET-PORT-SCAN` | Firewall blocks across many destination ports | `T1595.001` | MEDIUM |
| `auth.log` | `AUTH-SUDO-FAIL` | Repeated incorrect sudo password attempts | `T1548.003` | MEDIUM |
| `auth` / `windows` | `AUTH-IMPOSSIBLE-TRAVEL` | Far-apart logins within an impossible window | `T1078` | CRITICAL |
| `web` | `WEB-SQLI` | URL-decoded SQL injection payloads | `T1190` | CRITICAL |
| `web` | `WEB-CMDI` | OS command injection patterns | `T1059` | CRITICAL |
| `web` | `WEB-LFI` | Path traversal / `/etc/passwd` / `win.ini` probes | `T1083` | HIGH |
| `web` | `WEB-XSS` | Script tags, JS URIs, and event-handler payloads | `T1190` | HIGH |
| `web` | `WEB-SCANNER-UA` | `sqlmap`, `nikto`, `nmap`, `gobuster`, `nuclei`, etc. | `T1595.002` | MEDIUM |
| `web` | `WEB-SENSITIVE-PROBE` | `.env`, `.git`, `/wp-admin`, `/phpmyadmin` probes | `T1595.003` | MEDIUM |
| `web` | `WEB-DIR-SCAN` | Sustained 401/403/404 bursts | `T1595.003` | MEDIUM |
| `windows` | `WIN-4625-BRUTE` | Failed logon bursts (Event ID `4625`) | `T1110.001` | HIGH |
| `windows` | `WIN-4740-LOCKOUT` | Account lockout triggered (`4740`) | `T1110` | MEDIUM |
| `windows` | `WIN-4720-NEW-USER` | New local/domain account created (`4720`) | `T1136.001` | HIGH |
| `windows` | `WIN-4672-PUBLIC-PRIV` | Privileged logon from a public IP (`4672`) | `T1078.002` | HIGH |

---

## Quick Start

### 1. Launch the Interactive Web Dashboard

```bash
git clone https://github.com/ssrishti545-dot/logsentinel.git
cd logsentinel

python -m logsentinel --web
```

Open **http://127.0.0.1:8090** in your browser. Click **Run Demo Logs** in the top bar (or open the pre-seeded dashboard) to explore KPI cards, severity donut chart, top attacker IPs, MITRE ATT&CK techniques, drag-and-drop log analysis, and HTML/JSON report downloads.

### 2. CLI Mode

```bash
# Run on the included synthetic samples
python -m logsentinel --demo -v

# Analyze your own log file (format auto-detected) and export reports
python -m logsentinel /path/to/auth.log --json reports/auth.json --html reports/auth.html

# Force format if needed
python -m logsentinel events.csv --type windows
```

### 3. Optional: Online IP Enrichment (AbuseIPDB & VirusTotal)

```bash
pip install -r requirements.txt
cp .env.example .env
# Add ABUSEIPDB_API_KEY and/or VT_API_KEY to .env (never commit .env!)
python -m logsentinel samples/auth.log --online
```

IP reputation lookups are cached in SQLite (`data/logsentinel.db`) to save API quota.

---

## Architecture

```text
auth.log / access.log / Windows CSV
              │
              ▼
         parsers.py        (auto-detect + normalize into LogEvent objects)
              │
              ▼
        detectors.py       (MITRE ATT&CK rules + Haversine impossible travel)
              │
              ▼
       threat_intel.py     (optional --online: AbuseIPDB + VirusTotal + SQLite cache)
              │
        ┌─────┴─────┐
        ▼           ▼
   reporter.py   storage.py / webapp.py
  (CLI/JSON/HTML) (SQLite + SOC Web Dashboard)
```

---

## Testing & Linting

```bash
python -m unittest discover -s tests -v

# With dev dependencies installed
pip install -r requirements-dev.txt
ruff check .
pytest -v
```

---

## Resume Bullet Idea

> Built **LogSentinel**, a Python automated log analyzer and MITRE ATT&CK-mapped threat detector supporting Linux `auth.log`, Apache/Nginx access logs, and Windows Event CSVs with impossible-travel, brute-force, SQLi/XSS, and port-scan rules, cached AbuseIPDB/VirusTotal enrichment, XSS-safe HTML/JSON reports, a SQLite-backed SOC web dashboard, unit tests, and GitHub Actions CI.

## Disclaimer

Intended strictly for defensive monitoring, security education, and authorized lab environments. All included sample logs use synthetic RFC 5737 test IP addresses and harmless data.
