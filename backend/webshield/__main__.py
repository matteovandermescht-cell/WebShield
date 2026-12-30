"""Minimal local HTTP API for the WebShield MVP."""
from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .scanner import ScanError, scan_website


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, payload: dict) -> None:
        data = json.dumps(payload, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send(200, {"ok": True, "service": "WebShield", "version": "0.1.0"})
        else:
            self._send(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if self.path != "/api/scan":
            self._send(404, {"error": "Not found"})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size < 1 or size > 4096:
                raise ScanError("Request body must be between 1 and 4096 bytes.")
            payload = json.loads(self.rfile.read(size))
            if not isinstance(payload, dict) or not isinstance(payload.get("url"), str):
                raise ScanError("JSON body must contain a string field named 'url'.")
            self._send(200, scan_website(payload["url"]))
        except (ScanError, ValueError, json.JSONDecodeError) as exc:
            self._send(400, {"error": str(exc)})
        except Exception:
            self._send(500, {"error": "Unexpected scanner error."})

    def log_message(self, fmt: str, *args) -> None:
        print("WebShield:", fmt % args)


if __name__ == "__main__":
    host = os.getenv("WEBSHIELD_HOST", "127.0.0.1")
    port = int(os.getenv("WEBSHIELD_PORT", "8080"))
    print(f"WebShield API listening on http://{host}:{port}")
    ThreadingHTTPServer((host, port), Handler).serve_forever()
