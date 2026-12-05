"""
Deploy the threat-analyzer function with the Appwrite Server SDK (no CLI login needed).

What it does (idempotent):
  1. Creates the function (or updates its settings) from appwrite.config.json
  2. Sets function environment variables (GEMINI_API_KEY as a secret, table ID, model)
  3. Packages functions/threat-analyzer (src/ + requirements.txt) as .tar.gz and deploys it
  4. Waits until the build is "ready"

Usage:
    python scripts/deploy_function.py
Requires in root .env: APPWRITE_ENDPOINT, APPWRITE_PROJECT_ID, APPWRITE_API_KEY (with functions
read/write scope) and GEMINI_API_KEY.
"""

import io
import json
import os
import sys
import tarfile
import time
from pathlib import Path

from appwrite.client import Client
from appwrite.enums.project_key_scopes import ProjectKeyScopes
from appwrite.enums.runtime import Runtime
from appwrite.exception import AppwriteException
from appwrite.input_file import InputFile
from appwrite.services.functions import Functions
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

# Env vars copied from the local .env into the function (only if set locally).
FUNCTION_VARS = [
    ("GEMINI_API_KEY", True),
    ("APPWRITE_THREAT_LOGS_ID", False),
    ("APPWRITE_BUCKET_ID", False),
    ("APPWRITE_DATABASE_ID", False),
    ("GEMINI_MODEL", False),
    ("MAX_LOG_CHARS", False),
    ("GEMINI_MAX_ATTEMPTS", False),
    ("STORE_FILE_METADATA", False),
]


def require(name):
    value = os.environ.get(name, "").strip()
    if not value:
        sys.exit(f"ERROR: {name} is missing in .env")
    return value


def build_archive(func_dir):
    """tar.gz of src/ + requirements.txt (never includes .env files or caches)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        tar.add(func_dir / "requirements.txt", arcname="requirements.txt")
        for path in sorted((func_dir / "src").rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and not path.name.startswith(".env"):
                tar.add(path, arcname=str(path.relative_to(func_dir)).replace("\\", "/"))
    return buf.getvalue()


def upsert_function(functions, cfg):
    kwargs = dict(
        name=cfg["name"],
        runtime=Runtime(cfg["runtime"]),
        execute=cfg.get("execute", []),
        events=cfg["events"],
        schedule=cfg.get("schedule", ""),
        timeout=cfg["timeout"],
        enabled=cfg["enabled"],
        logging=cfg["logging"],
        entrypoint=cfg["entrypoint"],
        commands=cfg["commands"],
        scopes=[ProjectKeyScopes(s) for s in cfg["scopes"]],
    )
    try:
        functions.get(function_id=cfg["$id"])
        functions.update(function_id=cfg["$id"], **kwargs)
        print(f"[updated] function {cfg['$id']}")
    except AppwriteException as exc:
        if exc.code != 404:
            raise
        functions.create(function_id=cfg["$id"], **kwargs)
        print(f"[created] function {cfg['$id']}")


def upsert_variables(functions, function_id):
    existing = {v.key: v.id for v in functions.list_variables(function_id=function_id).variables}
    for key, secret in FUNCTION_VARS:
        value = os.environ.get(key, "").strip()
        if not value:
            continue
        if key in existing:
            functions.update_variable(function_id=function_id, variable_id=existing[key],
                                      key=key, value=value, secret=secret)
            print(f"[updated] variable {key}{' (secret)' if secret else ''}")
        else:
            functions.create_variable(function_id=function_id, variable_id="unique()",
                                      key=key, value=value, secret=secret)
            print(f"[created] variable {key}{' (secret)' if secret else ''}")


def main():
    endpoint = require("APPWRITE_ENDPOINT")
    project_id = require("APPWRITE_PROJECT_ID")
    api_key = require("APPWRITE_API_KEY")
    require("GEMINI_API_KEY")

    cfg = json.loads((ROOT / "appwrite.config.json").read_text(encoding="utf-8"))["functions"][0]
    func_dir = ROOT / cfg["path"]

    client = Client().set_endpoint(endpoint).set_project(project_id).set_key(api_key)
    functions = Functions(client)

    try:
        upsert_function(functions, cfg)
        upsert_variables(functions, cfg["$id"])

        archive = build_archive(func_dir)
        print(f"Uploading code ({len(archive)} bytes)...")
        deployment = functions.create_deployment(
            function_id=cfg["$id"],
            code=InputFile.from_bytes(archive, filename="code.tar.gz", mime_type="application/gzip"),
            activate=True,
            entrypoint=cfg["entrypoint"],
            commands=cfg["commands"],
        )
        print(f"Deployment {deployment.id} created, waiting for build...")

        status = ""
        for _ in range(120):  # up to ~6 minutes
            d = functions.get_deployment(function_id=cfg["$id"], deployment_id=deployment.id)
            status = str(getattr(d.status, "value", d.status))
            if status in ("ready", "failed", "canceled"):
                break
            time.sleep(3)
        print(f"Build status: {status}")
        if status != "ready":
            logs = getattr(d, "buildlogs", "") or ""
            print(logs[-3000:])
            sys.exit(1)
        print("Function is deployed and active.")
    except AppwriteException as exc:
        sys.exit(f"ERROR {exc.code}: {exc.message}")


if __name__ == "__main__":
    main()
