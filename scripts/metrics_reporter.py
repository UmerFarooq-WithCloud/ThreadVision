"""
Per-server metrics heartbeat for ThreatVision-AI.

Runs on each EC2 / VMware server and, every --interval seconds, upserts ONE row
(row id == server id) into the Appwrite `server_metrics` table with live
CPU / RAM / disk / network and recent auth activity. The dashboard reads this
table to draw the "EC2 Infrastructure Monitoring" cards. A server whose row has
not updated recently is shown as NOT CONNECTED, so no data is ever fabricated.

    python scripts/metrics_reporter.py --server-id ec2-server-01 \
        --name EC2-Server-01 --public-ip 100.58.202.103 --interval 30

Reads APPWRITE_* from the repo-root .env. This agent only READS its own machine
(psutil + journalctl) and upserts one small row; it never runs remediation.
"""

import argparse
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

import psutil
from appwrite.client import Client
from appwrite.exception import AppwriteException
from appwrite.services.tables_db import TablesDB
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

TABLE_ID = os.environ.get("APPWRITE_METRICS_ID", "server_metrics").strip()
DATABASE_ID = os.environ.get("APPWRITE_DATABASE_ID", "6b13b4fb0016ed151f3f").strip()

# Lines in the auth journal that mean "a login was rejected".
FAIL_PATTERNS = re.compile(
    r"Failed password|Invalid user|authentication failure|"
    r"Connection closed by (authenticating|invalid) user|"
    r"Disconnected from authenticating user|preauth",
    re.IGNORECASE,
)


def require(name):
    v = os.environ.get(name, "").strip()
    if not v:
        sys.exit(f"ERROR: {name} is missing in .env")
    return v


def read_auth_journal(minutes):
    """Return recent auth/authpriv log lines, or [] if the journal is unavailable."""
    try:
        out = subprocess.run(
            ["journalctl", "SYSLOG_FACILITY=10", "SYSLOG_FACILITY=4",
             "--since", f"{minutes} min ago", "--no-pager", "-o", "cat"],
            capture_output=True, text=True, timeout=20,
        )
        if out.returncode == 0:
            return [ln for ln in out.stdout.splitlines() if ln.strip()]
    except (FileNotFoundError, subprocess.SubprocessError):
        pass
    return []


def net_rate(prev, now, seconds):
    """Bytes/sec -> KB/s for in and out between two net_io_counters snapshots."""
    if prev is None or seconds <= 0:
        return 0.0, 0.0
    din = max(0, now.bytes_recv - prev.bytes_recv) / seconds / 1024.0
    dout = max(0, now.bytes_sent - prev.bytes_sent) / seconds / 1024.0
    return round(din, 2), round(dout, 2)


def gather(prev_net, elapsed, window_min):
    cpu = psutil.cpu_percent(interval=1)
    ram = psutil.virtual_memory().percent
    try:
        disk = psutil.disk_usage("/").percent
    except Exception:
        disk = psutil.disk_usage(str(ROOT)).percent
    now_net = psutil.net_io_counters()
    net_in, net_out = net_rate(prev_net, now_net, elapsed)

    auth_lines = read_auth_journal(window_min)
    failed = sum(1 for ln in auth_lines if FAIL_PATTERNS.search(ln))
    # log_rate = auth log lines per minute over the window.
    log_rate = round(len(auth_lines) / float(window_min), 2) if window_min else 0.0

    return now_net, {
        "cpu": round(cpu, 1),
        "ram": round(ram, 1),
        "disk": round(disk, 1),
        "net_in": net_in,
        "net_out": net_out,
        "failed_logins": int(failed),
        "log_rate": log_rate,
    }


def main():
    ap = argparse.ArgumentParser(description="ThreatVision per-server metrics heartbeat")
    ap.add_argument("--server-id", required=True, help="stable id, e.g. ec2-server-01")
    ap.add_argument("--name", default="", help="display name, e.g. EC2-Server-01")
    ap.add_argument("--public-ip", default="", help="public IP shown on the card")
    ap.add_argument("--interval", type=int, default=30, help="seconds between reports")
    ap.add_argument("--window", type=int, default=5, help="auth-log lookback window (minutes)")
    ap.add_argument("--once", action="store_true", help="report a single time and exit")
    ap.add_argument("--dry-run", action="store_true", help="print metrics, do not upload")
    args = ap.parse_args()

    server_id = args.server_id.strip()[:64]
    name = (args.name.strip() or server_id)[:64]
    public_ip = args.public_ip.strip()[:64]

    tables = None
    if not args.dry_run:
        endpoint = os.environ.get("APPWRITE_ENDPOINT", "https://cloud.appwrite.io/v1").strip()
        project = require("APPWRITE_PROJECT_ID")
        key = require("APPWRITE_API_KEY")
        tables = TablesDB(Client().set_endpoint(endpoint).set_project(project).set_key(key))

    print(f"[metrics] server={server_id} name={name} ip={public_ip or '-'} "
          f"interval={args.interval}s host={socket.gethostname()}")

    prev_net = None
    last_time = None
    while True:
        start = time.time()
        elapsed = (start - last_time) if last_time else args.interval
        prev_net, metrics = gather(prev_net, elapsed, args.window)
        last_time = time.time()

        data = {"server_name": name, "public_ip": public_ip, **metrics}
        if args.dry_run:
            print("[dry-run]", data)
        else:
            try:
                tables.upsert_row(database_id=DATABASE_ID, table_id=TABLE_ID,
                                  row_id=server_id, data=data)
                print(f"[ok] cpu={metrics['cpu']}% ram={metrics['ram']}% "
                      f"disk={metrics['disk']}% net_in={metrics['net_in']} net_out={metrics['net_out']} KB/s "
                      f"failed={metrics['failed_logins']} rate={metrics['log_rate']}/min")
            except AppwriteException as exc:
                print(f"[error] upsert failed: {exc.code} {exc.message}", file=sys.stderr)

        if args.once:
            break
        # cpu_percent already slept ~1s; sleep the remainder of the interval.
        remaining = args.interval - (time.time() - start)
        if remaining > 0:
            time.sleep(remaining)


if __name__ == "__main__":
    main()
