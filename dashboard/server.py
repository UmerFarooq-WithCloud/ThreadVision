"""
Local SOC dashboard server.

    python dashboard/server.py            # opens http://127.0.0.1:8000

Serves dashboard/index.html and a small JSON API that talks to Appwrite with the
server API key from the root .env. The key never reaches the browser, and the
server only listens on 127.0.0.1 (your own computer).

API:
    GET  /api/rows         latest threat_logs rows (up to 500)
    GET  /api/metrics      live per-server rows from the server_metrics table
    GET  /api/executions   latest 15 executions of the threat-analyzer function
    POST /api/upload       raw file body + header X-File-Name -> uploads to the bucket
"""

import json
import os
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

from appwrite.client import Client
from appwrite.exception import AppwriteException
from appwrite.id import ID
from appwrite.input_file import InputFile
from appwrite.query import Query
from appwrite.services.storage import Storage
from dotenv import load_dotenv

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
load_dotenv(ROOT / ".env")

HOST = "127.0.0.1"
PORT = int(os.environ.get("DASHBOARD_PORT", "8000"))
MAX_UPLOAD_BYTES = 20 * 1024 * 1024  # 20 MB
FUNCTION_ID = "threat-analyzer"


def require(name):
    value = os.environ.get(name, "").strip()
    if not value:
        sys.exit(f"ERROR: {name} is missing in .env")
    return value


PROJECT_ID = require("APPWRITE_PROJECT_ID")
DATABASE_ID = os.environ.get("APPWRITE_DATABASE_ID", "6b13b4fb0016ed151f3f").strip()
TABLE_ID = os.environ.get("APPWRITE_THREAT_LOGS_ID", "threat_logs").strip()
BUCKET_ID = os.environ.get("APPWRITE_BUCKET_ID", "6b13b48c0035ea7cce40").strip()
METRICS_TABLE_ID = os.environ.get("APPWRITE_METRICS_ID", "server_metrics").strip()

client = (
    Client()
    .set_endpoint(os.environ.get("APPWRITE_ENDPOINT", "https://cloud.appwrite.io/v1").strip())
    .set_project(PROJECT_ID)
    .set_key(require("APPWRITE_API_KEY"))
)
HEADERS = {"X-Appwrite-Project": PROJECT_ID, "accept": "application/json"}


def fetch_rows():
    rows, cursor = [], None
    while len(rows) < 500:
        queries = [Query.order_desc("$createdAt"), Query.limit(100)]
        if cursor:
            queries.append(Query.cursor_after(cursor))
        res = client.call("get", f"/tablesdb/{DATABASE_ID}/tables/{TABLE_ID}/rows", HEADERS,
                          {"queries": queries})
        batch = res.get("rows", [])
        rows.extend(batch)
        if len(batch) < 100:
            break
        cursor = batch[-1]["$id"]
    keep = ("$id", "$createdAt", "attack_type", "severity", "source_ip", "advice",
            "source", "file_id", "file_name")
    return [{k: r.get(k) for k in keep if k in r} for r in rows]


def fetch_metrics():
    try:
        res = client.call("get", f"/tablesdb/{DATABASE_ID}/tables/{METRICS_TABLE_ID}/rows",
                          HEADERS, {"queries": [Query.limit(100)]})
    except AppwriteException as exc:
        if exc.code in (401, 404):  # table missing or key lacks access
            return {"available": False, "items": []}
        raise
    keep = ("$id", "$updatedAt", "server_name", "public_ip", "cpu", "ram", "disk",
            "net_in", "net_out", "log_rate", "failed_logins")
    return {"available": True,
            "items": [{k: r.get(k) for k in keep if k in r} for r in res.get("rows", [])]}


def fetch_executions():
    try:
        res = client.call("get", f"/functions/{FUNCTION_ID}/executions", HEADERS,
                          {"queries": [Query.order_desc("$createdAt"), Query.limit(15)]})
    except AppwriteException as exc:
        if exc.code in (401, 404):  # key without functions.read, or function missing
            return {"available": False, "items": []}
        raise
    keep = ("$id", "$createdAt", "trigger", "status", "responseStatusCode", "duration", "errors")
    return {"available": True,
            "items": [{k: e.get(k) for k in keep} for e in res.get("executions", [])]}


def upload_file(name, data):
    result = Storage(client).create_file(
        bucket_id=BUCKET_ID, file_id=ID.unique(), file=InputFile.from_bytes(data, filename=name)
    )
    return {"file_id": result.id, "name": result.name}


class Handler(BaseHTTPRequestHandler):
    server_version = "SOCDashboard/1.0"

    def log_message(self, fmt, *args):  # quieter console
        if "/api/" in (args[0] if args else ""):
            return
        super().log_message(fmt, *args)

    def _send(self, status, body, ctype="application/json; charset=utf-8"):
        if not isinstance(body, (bytes, bytearray)):
            body = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _api(self, fn):
        try:
            self._send(200, fn())
        except AppwriteException as exc:
            self._send(502, {"error": f"Appwrite {exc.code}: {exc.message}"})
        except Exception as exc:
            self._send(500, {"error": f"{type(exc).__name__}: {exc}"})

    def _same_origin(self):
        # Blocks other websites in your browser from posting to this local server.
        origin = self.headers.get("Origin")
        allowed = {f"http://{HOST}:{PORT}", f"http://localhost:{PORT}"}
        return origin in allowed and self.headers.get("X-Requested-With") == "dashboard"

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif path == "/api/rows":
            self._api(fetch_rows)
        elif path == "/api/metrics":
            self._api(fetch_metrics)
        elif path == "/api/executions":
            self._api(fetch_executions)
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path.split("?", 1)[0] != "/api/upload":
            return self._send(404, {"error": "not found"})
        if not self._same_origin():
            return self._send(403, {"error": "forbidden"})
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return self._send(400, {"error": "Empty file"})
        if length > MAX_UPLOAD_BYTES:
            return self._send(413, {"error": "File too large (max 20 MB)"})
        name = Path(unquote(self.headers.get("X-File-Name", "upload.log"))).name or "upload.log"
        data = self.rfile.read(length)
        self._api(lambda: upload_file(name[:200], data))


def main():
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    url = f"http://{HOST}:{PORT}"
    print(f"SOC dashboard running at {url}  (press Ctrl+C to stop)")
    if "--no-browser" not in sys.argv:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
