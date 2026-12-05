"""
Resource / load monitor.

Runs on a server and samples CPU, memory and active TCP connections. When usage
crosses a threshold (possible DoS, crypto-mining, runaway process...), it builds a
short incident report and uploads it to the Appwrite bucket, so the threat-analyzer
function runs Gemini on it and the dashboard shows a row + alert.

    python scripts/resource_monitor.py                         # defaults, uploads on breach
    python scripts/resource_monitor.py --cpu 80 --conns 100    # custom thresholds
    python scripts/resource_monitor.py --once --dry-run        # print one report, upload nothing

Thresholds: --cpu (percent), --conns (established connections from a single IP).
A cooldown (default 300 s) stops it from uploading the same spike again and again.
"""

import argparse
import os
import socket
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

try:
    import psutil
except ImportError:
    sys.exit("ERROR: psutil is not installed. Run:  pip install psutil")


def gather():
    """Take one snapshot of system load. Returns a dict."""
    cpu = psutil.cpu_percent(interval=2)        # average over 2 s
    mem = psutil.virtual_memory().percent
    try:
        load1, load5, load15 = os.getloadavg()   # Unix only
    except (OSError, AttributeError):
        load1 = load5 = load15 = None

    ip_counts = Counter()
    try:
        for c in psutil.net_connections(kind="tcp"):
            if c.status == "ESTABLISHED" and c.raddr:
                ip_counts[c.raddr.ip] += 1
    except (psutil.AccessDenied, PermissionError):
        pass  # need root for all connections; run the service as root

    procs = []
    for p in psutil.process_iter(["name", "cpu_percent"]):
        procs.append((p.info.get("name") or "?", p.info.get("cpu_percent") or 0.0))
    procs.sort(key=lambda x: x[1], reverse=True)

    return {"cpu": cpu, "mem": mem, "load": (load1, load5, load15),
            "ip_counts": ip_counts, "top_procs": procs[:5]}


def is_breach(snap, cpu_threshold, conn_threshold):
    top_conn = max(snap["ip_counts"].values(), default=0)
    reasons = []
    if snap["cpu"] >= cpu_threshold:
        reasons.append(f"CPU {snap['cpu']:.0f}% >= {cpu_threshold}%")
    if top_conn >= conn_threshold:
        ip, n = snap["ip_counts"].most_common(1)[0]
        reasons.append(f"{n} connections from {ip} >= {conn_threshold}")
    return reasons


def build_report(snap, host, reasons, cpu_threshold):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        f"OPERATIONS/SECURITY ALERT - sustained high resource usage on host '{host}' at {now}.",
        "This may indicate a denial-of-service attempt, crypto-mining malware, or a runaway process.",
        f"Trigger: {'; '.join(reasons)}",
        "",
        f"CPU usage: {snap['cpu']:.1f}%   Memory usage: {snap['mem']:.1f}%",
    ]
    l1, l5, l15 = snap["load"]
    if l1 is not None:
        lines.append(f"Load average (1/5/15 min): {l1:.2f} / {l5:.2f} / {l15:.2f}")
    lines.append("")
    lines.append("Top remote IPs by established TCP connections:")
    if snap["ip_counts"]:
        for ip, n in snap["ip_counts"].most_common(10):
            lines.append(f"  {ip}  ->  {n} connections")
    else:
        lines.append("  (none visible - run as root to see all connections)")
    lines.append("")
    lines.append("Top processes by CPU:")
    for name, pct in snap["top_procs"]:
        lines.append(f"  {name}  {pct:.1f}%")
    return "\n".join(lines)


def upload(report, host):
    from appwrite.client import Client
    from appwrite.id import ID
    from appwrite.input_file import InputFile
    from appwrite.services.storage import Storage

    def need(name):
        v = os.environ.get(name, "").strip()
        if not v:
            sys.exit(f"ERROR: {name} is missing in .env")
        return v

    client = (Client()
              .set_endpoint(os.environ.get("APPWRITE_ENDPOINT", "https://cloud.appwrite.io/v1").strip())
              .set_project(need("APPWRITE_PROJECT_ID"))
              .set_key(need("APPWRITE_API_KEY")))
    bucket = os.environ.get("APPWRITE_BUCKET_ID", "6b13b48c0035ea7cce40").strip()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    name = f"{host}~~resource-{stamp}.log"
    result = Storage(client).create_file(
        bucket_id=bucket, file_id=ID.unique(),
        file=InputFile.from_bytes(report.encode("utf-8"), filename=name))
    return result.id, name


def main():
    ap = argparse.ArgumentParser(description="Alert when server load is too high.")
    ap.add_argument("--cpu", type=float, default=80.0, help="CPU%% threshold (default 80)")
    ap.add_argument("--conns", type=int, default=100,
                    help="established connections from one IP that counts as a flood (default 100)")
    ap.add_argument("--interval", type=int, default=30, help="seconds between checks (default 30)")
    ap.add_argument("--cooldown", type=int, default=300,
                    help="min seconds between uploads for a sustained spike (default 300)")
    ap.add_argument("--source", help="label for this machine (default: hostname)")
    ap.add_argument("--once", action="store_true", help="check once and exit")
    ap.add_argument("--dry-run", action="store_true", help="print the report, do not upload")
    args = ap.parse_args()

    host = (args.source or socket.gethostname() or "server").strip()[:64]
    print(f"Resource monitor on '{host}': CPU>={args.cpu}% or >={args.conns} conns/IP, "
          f"every {args.interval}s. Ctrl+C to stop.")

    last_upload = 0.0
    try:
        while True:
            snap = gather()
            reasons = is_breach(snap, args.cpu, args.conns)
            now = time.time()
            if args.dry_run:
                print(build_report(snap, host, reasons or ["(no breach - sample only)"], args.cpu))
            elif reasons and (now - last_upload) >= args.cooldown:
                report = build_report(snap, host, reasons, args.cpu)
                try:
                    file_id, name = upload(report, host)
                    last_upload = now
                    print(f"[{datetime.now():%H:%M:%S}] BREACH ({'; '.join(reasons)}) -> uploaded {name} ({file_id})")
                except Exception as exc:
                    print(f"[error] upload failed: {type(exc).__name__}: {exc}")
            elif reasons:
                print(f"[{datetime.now():%H:%M:%S}] breach ongoing ({'; '.join(reasons)}), cooling down")
            else:
                print(f"[{datetime.now():%H:%M:%S}] ok - CPU {snap['cpu']:.0f}%, mem {snap['mem']:.0f}%")
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
