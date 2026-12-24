"""Zero-dependency REST API and static web server for the LogSentinel dashboard."""

from __future__ import annotations

import argparse
import importlib.util
import json
import mimetypes
import os
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import __version__
from .analyzer import analyze_log_file, analyze_log_text
from .models import Alert, AnalysisReport
from .reporter import render_html
from .storage import DEFAULT_DB_PATH, LogStore

STATIC_DIR = Path(__file__).resolve().parent / "static"
SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"
MAX_REQUEST_BYTES = 15 * 1024 * 1024  # 15 MB

_RUN_ITEM_RE = re.compile(r"^/api/runs/(\d+)$")
_RUN_EXPORT_RE = re.compile(r"^/api/runs/(\d+)/export/(html|json)$")


def _module_available(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def _list_samples() -> list[str]:
    if not SAMPLES_DIR.is_dir():
        return []
    return sorted(
        p.name for p in SAMPLES_DIR.iterdir() if p.is_file() and p.suffix in {".log", ".csv"}
    )


def _dict_to_report(data: dict[str, Any]) -> AnalysisReport:
    alerts = [Alert(**a) for a in data.get("alerts", [])]
    return AnalysisReport(
        source_file=str(data.get("source_file", "")),
        log_type=str(data.get("log_type", "auth")),
        analyzed_at=str(data.get("analyzed_at", "")),
        online_enabled=bool(data.get("online_enabled", False)),
        events_parsed=int(data.get("events_parsed", 0)),
        events_skipped=int(data.get("events_skipped", 0)),
        unique_ips=int(data.get("unique_ips", 0)),
        risk_score=int(data.get("risk_score", 0)),
        verdict=str(data.get("verdict", "LOW")),
        alerts=alerts,
        top_ips=list(data.get("top_ips", [])),
        intel_notes=list(data.get("intel_notes", [])),
    )


def make_handler(store: LogStore) -> type[BaseHTTPRequestHandler]:
    class LogSentinelHandler(BaseHTTPRequestHandler):
        server_version = f"LogSentinel/{__version__}"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            print(f"[logsentinel-web] {self.address_string()} - {format % args}")

        def _security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'",
            )

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._security_headers()
            self.end_headers()
            self.wfile.write(body)

        def _send_bytes(
            self,
            body: bytes,
            content_type: str,
            status: int = HTTPStatus.OK,
            download_name: str = "",
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if download_name:
                safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", download_name)
                self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
            self._security_headers()
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any] | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json({"error": "Invalid Content-Length."}, HTTPStatus.BAD_REQUEST)
                return None
            if length < 0 or length > MAX_REQUEST_BYTES:
                self._send_json({"error": "Payload exceeds size limit."}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                return None
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json({"error": "Invalid JSON body."}, HTTPStatus.BAD_REQUEST)
                return None
            if not isinstance(data, dict):
                self._send_json({"error": "JSON body must be an object."}, HTTPStatus.BAD_REQUEST)
                return None
            return data

        def _serve_static(self, rel_path: str) -> None:
            clean = rel_path.lstrip("/") or "index.html"
            root = STATIC_DIR.resolve()
            target = (STATIC_DIR / clean).resolve()
            if root not in target.parents and target != root / "index.html":
                self._send_json({"error": "Forbidden"}, HTTPStatus.FORBIDDEN)
                return
            if not target.is_file():
                self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
                return
            mime, _ = mimetypes.guess_type(str(target))
            if target.suffix == ".css":
                mime = "text/css; charset=utf-8"
            elif target.suffix == ".js":
                mime = "application/javascript; charset=utf-8"
            elif target.suffix == ".html":
                mime = "text/html; charset=utf-8"
            self._send_bytes(target.read_bytes(), mime or "application/octet-stream")

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path in {"/", "/index.html"}:
                self._serve_static("index.html")
                return
            if path.startswith("/static/"):
                self._serve_static(path[len("/static/") :])
                return

            if path == "/api/health":
                self._send_json(
                    {
                        "status": "ok",
                        "version": __version__,
                        "capabilities": {
                            "requests_installed": _module_available("requests"),
                            "abuseipdb_configured": bool(os.getenv("ABUSEIPDB_API_KEY", "").strip()),
                            "vt_configured": bool(os.getenv("VT_API_KEY", "").strip()),
                        },
                    }
                )
                return

            if path == "/api/samples":
                self._send_json({"samples": _list_samples()})
                return

            if path == "/api/runs":
                log_type = (qs.get("type") or [""])[0]
                verdict = (qs.get("verdict") or [""])[0]
                self._send_json(
                    {
                        "runs": store.list_runs(log_type=log_type, verdict=verdict),
                        "stats": store.get_stats(),
                    }
                )
                return

            if path == "/api/alerts":
                sev = (qs.get("severity") or [""])[0]
                q = (qs.get("q") or [""])[0]
                self._send_json({"alerts": store.list_alerts(severity=sev, query=q)})
                return

            if m := _RUN_EXPORT_RE.match(path):
                run_id, fmt = int(m.group(1)), m.group(2)
                data = store.get_run(run_id)
                if data is None:
                    self._send_json({"error": "Run not found."}, HTTPStatus.NOT_FOUND)
                    return
                if fmt == "json":
                    self._send_bytes(
                        json.dumps(data, indent=2).encode("utf-8"),
                        "application/json; charset=utf-8",
                        download_name=f"logsentinel-run-{run_id}.json",
                    )
                else:
                    self._send_bytes(
                        render_html([_dict_to_report(data)]).encode("utf-8"),
                        "text/html; charset=utf-8",
                        download_name=f"logsentinel-run-{run_id}.html",
                    )
                return

            if m := _RUN_ITEM_RE.match(path):
                data = store.get_run(int(m.group(1)))
                if data is None:
                    self._send_json({"error": "Run not found."}, HTTPStatus.NOT_FOUND)
                    return
                self._send_json(data)
                return

            self._send_json({"error": "Endpoint not found."}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path

            if path == "/api/analyze/sample":
                body = self._read_json()
                if body is None:
                    return
                name = str(body.get("name", "")).strip()
                online = bool(body.get("online", False))
                available = _list_samples()
                if name not in available:
                    self._send_json(
                        {"error": "Sample not found.", "available": available},
                        HTTPStatus.NOT_FOUND,
                    )
                    return
                report = analyze_log_file(
                    SAMPLES_DIR / name,
                    online=online,
                    cache_get=store.get_cached_ip,
                    cache_set=store.set_cached_ip,
                )
                report.source_file = name
                run_id = store.save_report(report)
                payload = report.to_dict()
                payload["id"] = run_id
                self._send_json(payload, HTTPStatus.CREATED)
                return

            if path == "/api/analyze/raw":
                body = self._read_json()
                if body is None:
                    return
                content = body.get("content", "")
                if not isinstance(content, str) or not content.strip():
                    self._send_json({"error": "Log content is required."}, HTTPStatus.BAD_REQUEST)
                    return
                filename = Path(str(body.get("filename", "pasted.log")).replace("\\", "/")).name[:120]
                log_type = str(body.get("log_type", "auto"))
                online = bool(body.get("online", False))
                report = analyze_log_text(
                    content,
                    source_name=filename or "pasted.log",
                    log_type=log_type,
                    online=online,
                    cache_get=store.get_cached_ip,
                    cache_set=store.set_cached_ip,
                )
                run_id = store.save_report(report)
                payload = report.to_dict()
                payload["id"] = run_id
                self._send_json(payload, HTTPStatus.CREATED)
                return

            self._send_json({"error": "Endpoint not found."}, HTTPStatus.NOT_FOUND)

        def do_DELETE(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/api/runs":
                self._send_json({"deleted": store.clear_all()})
                return
            if m := _RUN_ITEM_RE.match(path):
                if not store.delete_run(int(m.group(1))):
                    self._send_json({"error": "Run not found."}, HTTPStatus.NOT_FOUND)
                    return
                self._send_json({"deleted": int(m.group(1))})
                return
            self._send_json({"error": "Endpoint not found."}, HTTPStatus.NOT_FOUND)

    return LogSentinelHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8090,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> ThreadingHTTPServer:
    store = LogStore(db_path=db_path)
    return ThreadingHTTPServer((host, port), make_handler(store))


def run_server(
    host: str = "127.0.0.1",
    port: int = 8090,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> None:
    server = create_server(host=host, port=port, db_path=db_path)
    actual_port = server.server_address[1]
    print(f"LogSentinel Dashboard running at http://{host}:{actual_port}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down LogSentinel server...")
    finally:
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the LogSentinel web dashboard.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH))
    args = parser.parse_args(argv)
    run_server(host=args.host, port=args.port, db_path=args.db)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
