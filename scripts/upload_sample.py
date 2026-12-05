"""
Upload one or more sample log files to the Appwrite bucket (this triggers the function).

Usage:
    python scripts/upload_sample.py                       # uploads all samples/*.log
    python scripts/upload_sample.py samples/ssh_bruteforce.log
"""

import os
import sys
from pathlib import Path

from appwrite.client import Client
from appwrite.exception import AppwriteException
from appwrite.id import ID
from appwrite.input_file import InputFile
from appwrite.services.storage import Storage
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")


def require(name):
    value = os.environ.get(name, "").strip()
    if not value:
        sys.exit(f"ERROR: {name} is missing in .env")
    return value


def main(argv):
    endpoint = os.environ.get("APPWRITE_ENDPOINT", "https://cloud.appwrite.io/v1").strip()
    project_id = require("APPWRITE_PROJECT_ID")
    api_key = require("APPWRITE_API_KEY")
    bucket_id = os.environ.get("APPWRITE_BUCKET_ID", "6b13b48c0035ea7cce40").strip()

    paths = [Path(p) for p in argv] or sorted((ROOT / "samples").glob("*.log"))
    if not paths:
        sys.exit("No log files found.")

    client = Client().set_endpoint(endpoint).set_project(project_id).set_key(api_key)
    storage = Storage(client)

    for path in paths:
        if not path.is_file():
            print(f"[skip] {path} not found")
            continue
        try:
            result = storage.create_file(
                bucket_id=bucket_id,
                file_id=ID.unique(),
                file=InputFile.from_path(str(path)),
            )
            file_id = result.get("$id") if isinstance(result, dict) else result.id
            print(f"[uploaded] {path.name} -> file id {file_id}")
        except AppwriteException as exc:
            print(f"[error] {path.name}: {exc.code} {exc.message}")

    print("Now check: Console -> Functions -> threat-analyzer -> Executions")


if __name__ == "__main__":
    main(sys.argv[1:])
