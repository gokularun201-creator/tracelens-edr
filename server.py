"""Minimal HTTP server for TraceLens-EDR dashboard and analysis API."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from engine.analyzer import analyze_logs

ROOT = Path(__file__).resolve().parent
STATIC_INDEX = ROOT / "static" / "index.html"
SCENARIOS_PATH = ROOT / "data" / "sample_incidents.json"


class TraceLensHandler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, payload: object) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path in ("/", "/index.html"):
            html = STATIC_INDEX.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if self.path == "/api/scenarios":
            scenarios = json.loads(SCENARIOS_PATH.read_text(encoding="utf-8"))
            self._send_json(200, scenarios)
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if self.path == "/api/analyze":
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            try:
                data = json.loads(raw)
                logs = data.get("logs", "")
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON payload"})
                return
            result = analyze_logs(logs)
            self._send_json(200, result)
            return

        self._send_json(404, {"error": "Not found"})


def main(port: int = 8095) -> None:
    server = HTTPServer(("127.0.0.1", port), TraceLensHandler)
    print(f"TraceLens-EDR running at http://127.0.0.1:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
