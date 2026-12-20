#!/usr/bin/env python3
"""Maly lokalni feedback server (127.0.0.1:18787) pro HTML mockupy v grafika-mockup-html/."""
import http.server
import json
import os
import threading
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FEEDBACK_FILE = ROOT / "feedback.json"
HOST = "127.0.0.1"
PORT = 18787
LOCK = threading.Lock()
COND = threading.Condition(LOCK)


def load_entries() -> list:
    if not FEEDBACK_FILE.exists():
        return []
    try:
        data = json.loads(FEEDBACK_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_entries(entries: list) -> None:
    tmp = FEEDBACK_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(entries, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, FEEDBACK_FILE)


class ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT.parent), **kwargs)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        super().end_headers()

    def _cors_headers(self):
        origin = self.headers.get("Origin", "")
        if origin in ("null", f"http://{HOST}:{PORT}", f"http://localhost:{PORT}"):
            self.send_header("Access-Control-Allow-Origin", origin)
        else:
            self.send_header("Access-Control-Allow-Origin", f"http://{HOST}:{PORT}")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def _send_json(self, status_code: int, payload) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self._cors_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors_headers()
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/feedback":
            with LOCK:
                entries = load_entries()
            self._send_json(200, entries)
            return

        if parsed.path == "/api/feedback/wait":
            qs = urllib.parse.parse_qs(parsed.query)
            try:
                timeout_s = max(1.0, min(7200.0, float(qs.get("timeout", ["3600"])[0])))
            except ValueError:
                timeout_s = 3600.0
            deadline = time.monotonic() + timeout_s
            with COND:
                while True:
                    entries = load_entries()
                    pending = [e for e in entries if e.get("status") == "pending"]
                    if pending:
                        break
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    COND.wait(timeout=min(rem, 5.0))
            try:
                self._send_json(200, {"pending": pending})
            except BrokenPipeError:
                pass
            return

        super().do_GET()

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path not in ("/api/feedback", "/api/feedback/update"):
            self.send_error(404, "Not found")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400, "Invalid Content-Length")
            return
        if length <= 0 or length > 65536:
            self.send_error(400, "Invalid body size")
            return
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            self.send_error(400, "Invalid JSON")
            return

        if parsed.path == "/api/feedback/update":
            target_id = payload.get("id")
            if target_id is None:
                self.send_error(400, "Missing id")
                return
            found = None
            with COND:
                entries = load_entries()
                for item in entries:
                    if item.get("id") == target_id:
                        if "status" in payload:
                            item["status"] = str(payload["status"])[:24]
                        if "reply" in payload:
                            item["reply"] = str(payload["reply"])[:4000]
                        found = dict(item)
                        break
                if found is not None:
                    save_entries(entries)
                    COND.notify_all()
            if found is None:
                self.send_error(404, "Entry not found")
                return
            self._send_json(200, {"ok": True, "entry": found})
            return

        text = str(payload.get("text", "")).strip()
        if not text:
            self.send_error(400, "Empty comment")
            return
        entry = {
            "id": int(time.time() * 1000),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "page": str(payload.get("page", ""))[:64],
            "view": str(payload.get("view", ""))[:64],
            "mode": str(payload.get("mode", ""))[:32],
            "theme": str(payload.get("theme", ""))[:16],
            "text": text[:2000],
            "status": "pending",
        }
        with COND:
            entries = load_entries()
            entries.append(entry)
            save_entries(entries)
            COND.notify_all()
        self._send_json(201, {"ok": True, "entry": entry})

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    if not FEEDBACK_FILE.exists():
        save_entries([])
    server = ReusableThreadingHTTPServer((HOST, PORT), Handler)
    print(f"Feedback server ready on http://{HOST}:{PORT}/grafika-mockup-html/variant-2/apchat.html", flush=True)
    server.serve_forever()
