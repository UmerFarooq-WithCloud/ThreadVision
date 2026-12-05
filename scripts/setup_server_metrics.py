"""
Create the `server_metrics` table used for live per-server metrics (one row per server,
keyed by server id). Idempotent: existing table/columns are skipped.

    python scripts/setup_server_metrics.py

Reads APPWRITE_* from the root .env.
"""

import os
import sys
import time
from pathlib import Path

from appwrite.client import Client
from appwrite.exception import AppwriteException
from appwrite.services.tables_db import TablesDB
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

TABLE_ID = os.environ.get("APPWRITE_METRICS_ID", "server_metrics").strip()

# (key, kind, size-or-None)
COLUMNS = [
    ("server_name", "varchar", 64),
    ("public_ip", "varchar", 64),
    ("cpu", "float", None),
    ("ram", "float", None),
    ("disk", "float", None),
    ("net_in", "float", None),
    ("net_out", "float", None),
    ("log_rate", "float", None),
    ("failed_logins", "integer", None),
]


def require(name):
    v = os.environ.get(name, "").strip()
    if not v:
        sys.exit(f"ERROR: {name} is missing in .env")
    return v


def main():
    endpoint = os.environ.get("APPWRITE_ENDPOINT", "https://cloud.appwrite.io/v1").strip()
    project = require("APPWRITE_PROJECT_ID")
    key = require("APPWRITE_API_KEY")
    database_id = os.environ.get("APPWRITE_DATABASE_ID", "6b13b4fb0016ed151f3f").strip()

    tables = TablesDB(Client().set_endpoint(endpoint).set_project(project).set_key(key))
    print(f"Database: {database_id}\nTable   : {TABLE_ID}")

    # 1. Create the table if it does not exist.
    try:
        tables.get_table(database_id=database_id, table_id=TABLE_ID)
        print("Table already exists.")
    except AppwriteException as exc:
        if exc.code != 404:
            sys.exit(f"ERROR {exc.code}: {exc.message}")
        tables.create_table(database_id=database_id, table_id=TABLE_ID, name="server_metrics")
        print("Table created.")
        time.sleep(1)

    # 2. Create columns (skip existing).
    existing = {c.get("key") if isinstance(c, dict) else c.key
                for c in tables.list_columns(database_id=database_id, table_id=TABLE_ID).columns}
    created = []
    for key_name, kind, size in COLUMNS:
        if key_name in existing:
            print(f"  [skip]    {key_name}")
            continue
        try:
            if kind == "varchar":
                tables.create_varchar_column(database_id=database_id, table_id=TABLE_ID,
                                             key=key_name, size=size, required=False)
            elif kind == "float":
                tables.create_float_column(database_id=database_id, table_id=TABLE_ID,
                                           key=key_name, required=False)
            elif kind == "integer":
                tables.create_integer_column(database_id=database_id, table_id=TABLE_ID,
                                             key=key_name, required=False)
            created.append(key_name)
            print(f"  [created] {key_name} ({kind})")
        except AppwriteException as exc:
            print(f"  [error]   {key_name}: {exc.code} {exc.message}")

    if created:
        print("Waiting for columns to become available...")
        for _ in range(30):
            status = {(c.get("key") if isinstance(c, dict) else c.key):
                      (c.get("status") if isinstance(c, dict) else c.status)
                      for c in tables.list_columns(database_id=database_id, table_id=TABLE_ID).columns}
            if all(str(status.get(k)).endswith("available") for k in created):
                break
            time.sleep(2)
    print("Done.")


if __name__ == "__main__":
    main()
