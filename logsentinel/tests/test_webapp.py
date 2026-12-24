"""Integration tests for SQLite LogStore and the LogSentinel web API."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from logsentinel.storage import LogStore
from logsentinel.webapp import create_server


class TestLogStoreAndAPI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "ls.db"
        self.server = create_server(host="127.0.0.1", port=0, db_path=self.db_path)
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=3)
        self._tmp.cleanup()

    def _req(self, method: str, path: str, body: dict | None = None) -> tuple[int, bytes, dict[str, str]]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(f"{self.base}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read(), dict(resp.headers.items())
        except urllib.error.HTTPError as err:
            return err.code, err.read(), dict(err.headers.items())

    def test_frontend_and_security_headers(self) -> None:
        st, body, hdrs = self._req("GET", "/")
        self.assertEqual(st, 200)
        self.assertIn(b"LogSentinel", body)
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")

        st_js, _, _ = self._req("GET", "/static/app.js")
        self.assertEqual(st_js, 200)

        st_trav, _, _ = self._req("GET", "/static/../../pyproject.toml")
        self.assertIn(st_trav, {403, 404})

    def test_sample_analysis_alerts_exports_and_delete(self) -> None:
        st, body, _ = self._req("POST", "/api/analyze/sample", {"name": "auth.log"})
        self.assertEqual(st, 201)
        run = json.loads(body)
        run_id = run["id"]
        self.assertEqual(run["verdict"], "CRITICAL")

        st_alerts, alerts_bytes, _ = self._req("GET", "/api/alerts?severity=critical&q=T1078")
        self.assertEqual(st_alerts, 200)
        alerts = json.loads(alerts_bytes)["alerts"]
        self.assertGreaterEqual(len(alerts), 1)

        st_html, html_bytes, _ = self._req("GET", f"/api/runs/{run_id}/export/html")
        self.assertEqual(st_html, 200)
        self.assertIn(b"LogSentinel Alert Report", html_bytes)

        st_del, _, _ = self._req("DELETE", f"/api/runs/{run_id}")
        self.assertEqual(st_del, 200)

    def test_raw_log_upload_and_ip_cache(self) -> None:
        st, body, _ = self._req(
            "POST",
            "/api/analyze/raw",
            {
                "filename": "mini_web.log",
                "log_type": "web",
                "content": (
                    '198.51.100.3 - - [24/Dec/2026:10:00:00 +0000] '
                    '"GET /login?user=admin\'%20OR%201=1 HTTP/1.1" 200 120 "-" "sqlmap/1.8"\n'
                ),
            },
        )
        self.assertEqual(st, 201)
        rep = json.loads(body)
        self.assertIn("WEB-SQLI", {a["rule_id"] for a in rep["alerts"]})

        store = LogStore(self.db_path)
        store.set_cached_ip("45.33.32.156", {"abuseipdb": {"abuse_confidence": 88}})
        self.assertEqual(store.get_cached_ip("45.33.32.156")["abuseipdb"]["abuse_confidence"], 88)


if __name__ == "__main__":
    unittest.main()
