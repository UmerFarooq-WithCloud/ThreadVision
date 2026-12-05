"""
Quick check that GEMINI_API_KEY (from the root .env) works.

Usage:
    python scripts/check_gemini.py
"""

import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from google import genai

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

api_key = os.environ.get("GEMINI_API_KEY", "").strip()
model = os.environ.get("GEMINI_MODEL", "gemini-3.8-flash").strip()
if not api_key:
    sys.exit("ERROR: GEMINI_API_KEY is missing in .env")

client = genai.Client(api_key=api_key)
try:
    response = client.models.generate_content(model=model, contents="Reply with exactly: GEMINI_OK")
except Exception as exc:
    sys.exit(f"ERROR ({type(exc).__name__}): {exc}")

print(f"Model   : {model}")
print(f"Response: {(response.text or '').strip()}")
