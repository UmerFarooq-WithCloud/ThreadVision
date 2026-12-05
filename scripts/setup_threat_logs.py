"""
Create the columns of the threat_logs table (idempotent: existing columns are skipped).

Usage:
    python scripts/setup_threat_logs.py
Reads APPWRITE_ENDPOINT, APPWRITE_PROJECT_ID, APPWRITE_API_KEY, APPWRITE_DATABASE_ID,
APPWRITE_THREAT_LOGS_ID and STORE_FILE_METADATA from the root .env file.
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

# (key, kind, size, required)
BASE_COLUMNS = [
    ("attack_type", "varchar", 255, True),
    ("severity", "varchar", 32, True),
    ("source_ip", "varchar", 255, True),
    ("advice", "text", None, True),
    ("source", "varchar", 64, False),
]
METADATA_COLUMNS = [
    ("file_id", "varchar", 64, False),
    ("file_name", "varchar", 255, False),
]


def require(name):
    value = os.environ.get(name, "").strip()
    if not value:
        sys.exit(f"ERROR: {name} is missing in .env")
    return value


def column_key(col):
    if isinstance(col, dict):
        return col.get("key")
    return getattr(col, "key", None)


def column_status(col):
    if isinstance(col, dict):
        return col.get("status")
    return getattr(col, "status", None)


def list_columns(tables, database_id, table_id):
    result = tables.list_columns(database_id=database_id, table_id=table_id)
    cols = result.get("columns", []) if isinstance(result, dict) else result.columns
    return {column_key(c): column_status(c) for c in cols}


def main():
    endpoint = os.environ.get("APPWRITE_ENDPOINT", "https://cloud.appwrite.io/v1").strip()
    project_id = require("APPWRITE_PROJECT_ID")
    api_key = require("APPWRITE_API_KEY")
    database_id = os.environ.get("APPWRITE_DATABASE_ID", "6b13b4fb0016ed151f3f").strip()
    table_id = os.environ.get("APPWRITE_THREAT_LOGS_ID", "threat_logs").strip()
    store_metadata = os.environ.get("STORE_FILE_METADATA", "false").strip().lower() == "true"

    client = Client().set_endpoint(endpoint).set_project(project_id).set_key(api_key)
    tables = TablesDB(client)

    print(f"Endpoint : {endpoint}")
    print(f"Database : {database_id}")
    print(f"Table    : {table_id}")

    try:
        existing = list_columns(tables, database_id, table_id)
    except AppwriteException as exc:
        sys.exit(f"ERROR {exc.code}: {exc.message}\n"
                 "Check APPWRITE_DATABASE_ID / APPWRITE_THREAT_LOGS_ID and the API key scopes.")

    print(f"Existing columns: {sorted(k for k in existing if k) or 'none'}")

    wanted = BASE_COLUMNS + (METADATA_COLUMNS if store_metadata else [])
    created = []
    for key, kind, size, required in wanted:
        if key in existing:
            print(f"  [skip]    {key} already exists (status: {existing[key]})")
            continue
        try:
            if kind == "varchar":
                tables.create_varchar_column(
                    database_id=database_id, table_id=table_id,
                    key=key, size=size, required=required,
                )
            else:
                tables.create_text_column(
                    database_id=database_id, table_id=table_id,
                    key=key, required=required,
                )
            created.append(key)
            print(f"  [created] {key} ({kind}{f' {size}' if size else ''}, required={required})")
        except AppwriteException as exc:
            print(f"  [error]   {key}: {exc.code} {exc.message}")

    # Columns are created asynchronously; wait until they are "available".
    if created:
        print("Waiting for columns to become available...")
        for _ in range(30):
            status = list_columns(tables, database_id, table_id)
            pending = [k for k in created if status.get(k) != "available"]
            if not pending:
                break
            time.sleep(2)
        status = list_columns(tables, database_id, table_id)
        for key in created:
            print(f"  {key}: {status.get(key)}")

    print("Done.")


if __name__ == "__main__":
    main()
