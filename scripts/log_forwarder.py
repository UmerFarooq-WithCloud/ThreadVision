"""
Continuous log forwarder.

Watches one or more log files and, on an interval, uploads any NEW lines to the
Appwrite bucket. Each upload triggers the threat-analyzer function, so rows keep
flowing into threat_logs and the dashboard fills on its own.

Use it to tail logs coming from your own lab machine / VM.

Examples:
    # Watch one file, check every 60 seconds (default)
    python scripts/log_forwarder.py "C:\\logs\\auth.log"

    # Watch several files, check every 30 seconds
    python scripts/log_forwarder.py --interval 30 "C:\\logs\\auth.log" "C:\\logs\\access.log"

    # Watch every *.log file in a folder
    python scripts/log_forwarder.py --dir "C:\\lab-logs"

Stop it any time with Ctrl+C. It remembers how far it read in
scripts/.forwarder_state.json, so it never re-sends the same lines.

Only forwards a chunk when at least MIN_NEW_LINES new lines have appeared, so you
do not spend Gemini calls on one or two lines at a time.
"""

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from appwrite.client import Client
from appwrite.exception import AppwriteException
from appwrite.id import ID
from appwrite.input_file import InputFile
from appwrite.services.storage import Storage
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
STATE_FILE = ROOT / "scripts" / ".forwarder_state.json"
JOURNAL_CURSOR = ROOT / "scripts" / ".journal_cursor"
load_dotenv(ROOT / ".env")

MIN_NEW_LINES = 5          # wait for at least this many new lines before uploading
MAX_CHUNK_BYTES = 500_000  # safety cap per upload


def require(name):
    value = os.environ.get(name, "").strip()
    if not value:
        sys.exit(f"ERROR: {name} is missing in .env")
    return value


def make_storage():
    client = (
        Client()
        .set_endpoint(os.environ.get("APPWRITE_ENDPOINT", "https://cloud.appwrite.io/v1").strip())
        .set_project(require("APPWRITE_PROJECT_ID"))
        .set_key(require("APPWRITE_API_KEY"))
    )
    return Storage(client), os.environ.get("APPWRITE_BUCKET_ID", "6b13b48c0035ea7cce40").strip()


def load_state():
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_state(state):
    STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")


def read_new_bytes(path, state):
    """Return new text since last read. Handles log rotation (file shrank)."""
    key = str(path.resolve())
    size = path.stat().st_size
    offset = state.get(key, {}).get("offset", 0)
    if size < offset:          # file was rotated/truncated; start over
        offset = 0
    if size == offset:
        return "", state
    with open(path, "rb") as fh:
        fh.seek(offset)
        data = fh.read(MAX_CHUNK_BYTES)
        new_offset = fh.tell()
    state[key] = {"offset": new_offset}
    return data.decode("utf-8", errors="replace"), state


def upload_chunk(storage, bucket_id, source_name, text, source_tag):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    base = f"{Path(source_name).stem}-{stamp}.log"
    # "<source>~~<name>" lets the function tag each row with the machine it came from.
    name = f"{source_tag}~~{base}" if source_tag else base
    result = storage.create_file(
        bucket_id=bucket_id, file_id=ID.unique(),
        file=InputFile.from_bytes(text.encode("utf-8"), filename=name),
    )
    return result.id, name


def resolve_targets(args):
    """Current files to watch. Re-evaluated each cycle so new/rotated files appear."""
    targets = [Path(p) for p in args.files]
    if args.dir:
        targets += sorted(Path(args.dir).glob("*.log"))
    return targets


def read_journal():
    """Return new auth/authpriv journal lines since last cursor (None if journalctl missing)."""
    cmd = ["journalctl", "SYSLOG_FACILITY=10", "SYSLOG_FACILITY=4",
           "--no-pager", "-o", "short-iso", f"--cursor-file={JOURNAL_CURSOR}"]
    if not JOURNAL_CURSOR.exists():
        cmd += ["--since", "15 min ago"]  # first run: don't dump the whole journal
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except FileNotFoundError:
        return None
    return res.stdout or ""


def run_journal_mode(args, storage, bucket_id, source_tag):
    print(f"Watching systemd journal (auth events) as source '{source_tag}', "
          f"every {args.interval}s. Ctrl+C to stop.", flush=True)
    pending = []
    try:
        while True:
            text = read_journal()
            if text is None:
                print("[error] journalctl not found - is this a systemd system?", flush=True)
                break
            pending += [ln for ln in text.splitlines() if ln.strip()]
            if len(pending) >= args.min_lines:
                try:
                    file_id, name = upload_chunk(storage, bucket_id, "journal", "\n".join(pending), source_tag)
                    print(f"[{datetime.now():%H:%M:%S}] sent {len(pending)} journal lines -> {name} ({file_id})", flush=True)
                    pending = []
                except AppwriteException as exc:
                    print(f"[error] {exc.code} {exc.message}", flush=True)
            else:
                print(f"[{datetime.now():%H:%M:%S}] {len(pending)} new auth line(s) (waiting for {args.min_lines})", flush=True)
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.")


def main():
    parser = argparse.ArgumentParser(description="Forward new log lines to Appwrite.")
    parser.add_argument("files", nargs="*", help="log file path(s) to watch")
    parser.add_argument("--dir", help="watch every *.log file in this folder")
    parser.add_argument("--interval", type=int, default=60, help="seconds between checks (default 60)")
    parser.add_argument("--min-lines", type=int, default=MIN_NEW_LINES,
                        help=f"min new lines before uploading (default {MIN_NEW_LINES})")
    parser.add_argument("--once", action="store_true", help="check once and exit")
    parser.add_argument("--source", help="label for this machine (default: its hostname)")
    parser.add_argument("--journal", action="store_true",
                        help="read SSH/auth events from the systemd journal instead of a file")
    args = parser.parse_args()

    source_tag = (args.source or socket.gethostname() or "server").strip()[:64]
    storage, bucket_id = make_storage()

    if args.journal:
        run_journal_mode(args, storage, bucket_id, source_tag)
        return

    if not args.files and not args.dir:
        sys.exit("ERROR: pass file path(s), --dir <folder>, or --journal.")

    state = load_state()
    warned = set()

    print(f"Watching as source '{source_tag}', every {args.interval}s. Ctrl+C to stop.")
    for t in resolve_targets(args):
        print(f"  - {t}")

    try:
        while True:
            for path in resolve_targets(args):
                if not path.exists():
                    if str(path) not in warned:
                        print(f"[warn] {path} does not exist yet; waiting for it. "
                              f"On modern Ubuntu run: sudo apt install -y rsyslog  (creates /var/log/auth.log)")
                        warned.add(str(path))
                    continue
                try:
                    text, state = read_new_bytes(path, state)
                except FileNotFoundError:
                    continue
                lines = [ln for ln in text.splitlines() if ln.strip()]
                if len(lines) < args.min_lines:
                    # Not enough yet: roll the offset back so we re-read next time.
                    key = str(path.resolve())
                    if lines:
                        state[key]["offset"] -= len(text.encode("utf-8"))
                    continue
                try:
                    file_id, name = upload_chunk(storage, bucket_id, path.name, "\n".join(lines), source_tag)
                    print(f"[{datetime.now():%H:%M:%S}] {path.name}: sent {len(lines)} lines -> {name} ({file_id})")
                    save_state(state)
                except AppwriteException as exc:
                    print(f"[error] {path.name}: {exc.code} {exc.message}")
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.")
        save_state(state)


if __name__ == "__main__":
    main()
