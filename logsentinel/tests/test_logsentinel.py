"""Unit tests for LogSentinel parsers, detection rules, threat intel, and reporters."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from logsentinel import analyze_log_file, analyze_log_text
from logsentinel.cli import main as cli_main
from logsentinel.models import Alert
from logsentinel.reporter import render_html
from logsentinel.threat_intel import enrich_alerts_with_intel

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


class TestAuthDetections(unittest.TestCase):
    def test_sample_auth_log_rules(self) -> None:
        rep = analyze_log_file(SAMPLES_DIR / "auth.log")
        self.assertEqual(rep.log_type, "auth")
        self.assertEqual(rep.verdict, "CRITICAL")
        rule_ids = {a.rule_id for a in rep.alerts}
        self.assertIn("SSH-BRUTE-FORCE", rule_ids)
        self.assertIn("SSH-PASSWORD-SPRAY", rule_ids)
        self.assertIn("SSH-BRUTE-SUCCESS", rule_ids)
        self.assertIn("NET-PORT-SCAN", rule_ids)
        self.assertIn("AUTH-IMPOSSIBLE-TRAVEL", rule_ids)
        self.assertIn("AUTH-SUDO-FAIL", rule_ids)


class TestWebDetections(unittest.TestCase):
    def test_sample_nginx_rules(self) -> None:
        rep = analyze_log_file(SAMPLES_DIR / "nginx_access.log")
        self.assertEqual(rep.log_type, "web")
        self.assertEqual(rep.verdict, "CRITICAL")
        rule_ids = {a.rule_id for a in rep.alerts}
        self.assertIn("WEB-SQLI", rule_ids)
        self.assertIn("WEB-XSS", rule_ids)
        self.assertIn("WEB-LFI", rule_ids)
        self.assertIn("WEB-CMDI", rule_ids)
        self.assertIn("WEB-SCANNER-UA", rule_ids)
        self.assertIn("WEB-SENSITIVE-PROBE", rule_ids)
        self.assertIn("WEB-DIR-SCAN", rule_ids)

    def test_clean_web_log_is_low(self) -> None:
        raw = (
            '192.0.2.10 - - [24/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 500 "-" "Mozilla/5.0"\n'
            '192.0.2.10 - - [24/Dec/2026:10:00:05 +0000] "GET /docs HTTP/1.1" 200 1200 "-" "Mozilla/5.0"\n'
        )
        rep = analyze_log_text(raw)
        self.assertEqual(rep.risk_score, 0)
        self.assertEqual(rep.verdict, "LOW")
        self.assertEqual(len(rep.alerts), 0)


class TestWindowsDetections(unittest.TestCase):
    def test_sample_windows_csv_rules(self) -> None:
        rep = analyze_log_file(SAMPLES_DIR / "windows_security.csv")
        self.assertEqual(rep.log_type, "windows")
        self.assertEqual(rep.verdict, "CRITICAL")
        rule_ids = {a.rule_id for a in rep.alerts}
        self.assertIn("WIN-4625-BRUTE", rule_ids)
        self.assertIn("WIN-4740-LOCKOUT", rule_ids)
        self.assertIn("WIN-4720-NEW-USER", rule_ids)
        self.assertIn("WIN-4672-PUBLIC-PRIV", rule_ids)
        self.assertIn("AUTH-IMPOSSIBLE-TRAVEL", rule_ids)


class TestThreatIntelAndReporting(unittest.TestCase):
    def test_abuseipdb_and_vt_enrichment_with_cache(self) -> None:
        alert = Alert(
            rule_id="SSH-BRUTE-FORCE",
            title="SSH brute",
            severity="medium",
            score=60,
            mitre_id="T1110.001",
            mitre_tactic="Credential Access",
            log_type="auth",
            source_ip="45.33.32.156",
        )
        cache: dict[str, dict] = {}
        with (
            patch(
                "logsentinel.threat_intel._query_abuseipdb",
                return_value={"abuse_confidence": 92, "total_reports": 140, "country": "US", "isp": "Test"},
            ),
            patch(
                "logsentinel.threat_intel._query_virustotal_ip",
                return_value={"malicious": 6, "suspicious": 1, "country": "US", "as_owner": "TestAS"},
            ),
            patch.dict("os.environ", {"ABUSEIPDB_API_KEY": "k1", "VT_API_KEY": "k2"}),
            patch.dict("sys.modules", {"requests": MagicMock()}),
        ):
            enrich_alerts_with_intel([alert], cache_get=cache.get, cache_set=cache.__setitem__)

        self.assertIn("abuseipdb", alert.threat_intel)
        self.assertIn("virustotal", alert.threat_intel)
        self.assertEqual(alert.severity, "high")
        self.assertEqual(alert.score, 70)
        self.assertIn("45.33.32.156", cache)

    def test_html_report_escapes_xss(self) -> None:
        raw = (
            '198.51.100.8 - - [24/Dec/2026:10:00:00 +0000] '
            '"GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n'
        )
        rep = analyze_log_text(raw)
        html_out = render_html([rep])
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)

    def test_cli_demo_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jpath = Path(tmp) / "alerts.json"
            hpath = Path(tmp) / "alerts.html"
            rc = cli_main(["--demo", "--no-color", "--json", str(jpath), "--html", str(hpath)])
            self.assertEqual(rc, 0)
            data = json.loads(jpath.read_text(encoding="utf-8"))
            self.assertEqual(len(data), 3)
            self.assertTrue(hpath.is_file())


if __name__ == "__main__":
    unittest.main()
