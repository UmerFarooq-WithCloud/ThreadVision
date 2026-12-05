"""Unit tests for functions/threat-analyzer/src/main.py. Appwrite and Gemini are fully mocked."""

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from appwrite.exception import AppwriteException

MAIN_PATH = Path(__file__).resolve().parent.parent / "functions" / "threat-analyzer" / "src" / "main.py"
spec = importlib.util.spec_from_file_location("threat_analyzer_main", MAIN_PATH)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

BUCKET = m.DEFAULT_BUCKET_ID
GOOD_ANALYSIS = {
    "attack_type": "SSH Brute Force",
    "severity": "Critical",
    "source_ip": "185.220.101.47",
    "advice": "1. Block the IP. 2. Disable password auth.",
}


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------
class FakeRes:
    def json(self, data, status=200):
        return {"status": status, "body": data}


class FakeContext:
    def __init__(self, headers=None, body=None, body_raises=False):
        self.logs, self.errors = [], []
        self.res = FakeRes()
        if body_raises:
            self.req = _RaisingReq(headers or {})
        else:
            self.req = SimpleNamespace(
                headers=headers or {}, body_text="", body="",
                body_json=body if body is not None else {},
            )

    def log(self, msg):
        self.logs.append(str(msg))

    def error(self, msg):
        self.errors.append(str(msg))


class _RaisingReq:
    def __init__(self, headers):
        self.headers = headers
        self.body_text = ""
        self.body = ""

    @property
    def body_json(self):
        raise ValueError("Expecting value: line 1 column 1 (char 0)")


class FakeStorage:
    content = b""
    calls = []

    def __init__(self, client):
        pass

    def get_file_download(self, bucket_id, file_id):
        FakeStorage.calls.append((bucket_id, file_id))
        return FakeStorage.content

    def get_file(self, bucket_id, file_id):
        return {"name": "from-meta.log"}


class FakeTables:
    rows = []
    raise_exc = None

    def __init__(self, client):
        pass

    def create_row(self, database_id, table_id, row_id, data):
        if FakeTables.raise_exc:
            raise FakeTables.raise_exc
        FakeTables.rows.append(
            {"database_id": database_id, "table_id": table_id, "row_id": row_id, "data": data}
        )
        return SimpleNamespace(id="row123")


class FakeModels:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def generate_content(self, model, contents, config):
        self.calls.append({"model": model, "contents": contents, "config": config})
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return SimpleNamespace(text=item)


class FakeGenaiClient:
    models = None

    def __init__(self, api_key):
        self.api_key = api_key
        self.models = FakeGenaiClient.models


@pytest.fixture(autouse=True)
def setup(monkeypatch):
    for var in [
        "APPWRITE_BUCKET_ID", "APPWRITE_DATABASE_ID", "APPWRITE_THREAT_LOGS_ID",
        "GEMINI_MODEL", "MAX_LOG_CHARS", "GEMINI_MAX_ATTEMPTS", "STORE_FILE_METADATA",
        "APPWRITE_API_KEY", "APPWRITE_ENDPOINT", "APPWRITE_PROJECT_ID",
    ]:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setenv("APPWRITE_FUNCTION_API_ENDPOINT", "https://example.test/v1")
    monkeypatch.setenv("APPWRITE_FUNCTION_PROJECT_ID", "proj")
    monkeypatch.setattr(m, "Storage", FakeStorage)
    monkeypatch.setattr(m, "TablesDB", FakeTables)
    monkeypatch.setattr(m.genai, "Client", FakeGenaiClient)
    monkeypatch.setattr(m.time, "sleep", lambda s: None)
    FakeStorage.content = b"Failed password for root from 185.220.101.47"
    FakeStorage.calls = []
    FakeTables.rows = []
    FakeTables.raise_exc = None
    FakeGenaiClient.models = FakeModels([json.dumps(GOOD_ANALYSIS)])


def event_ctx(body=None, event=None, key="dyn-key"):
    headers = {"X-Appwrite-Event": event or f"buckets.{BUCKET}.files.abc.create",
               "x-appwrite-key": key}
    body = body if body is not None else {"$id": "abc", "bucketId": BUCKET, "name": "ssh.log"}
    return FakeContext(headers=headers, body=body)


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------
def test_event_flow_saves_row():
    out = m.main(event_ctx())
    assert out["status"] == 200
    body = out["body"]
    assert body["ok"] is True
    assert body["file_id"] == "abc"
    assert body["row_id"] == "row123"
    assert body["truncated"] is False
    assert body["analysis"] == GOOD_ANALYSIS
    assert FakeStorage.calls == [(BUCKET, "abc")]
    row = FakeTables.rows[0]
    assert row["database_id"] == m.DEFAULT_DATABASE_ID
    assert row["table_id"] == "threat_logs"
    assert {k: row["data"][k] for k in GOOD_ANALYSIS} == GOOD_ANALYSIS
    assert row["data"]["source"] == "Manual upload"  # file name "ssh.log" carries no ~~ tag
    assert row["row_id"]


def test_source_from_filename():
    m.main(event_ctx(body={"$id": "abc", "bucketId": BUCKET, "name": "ubuntu-server1~~auth-x.log"}))
    assert FakeTables.rows[0]["data"]["source"] == "ubuntu-server1"


def test_prompt_wraps_log_and_uses_schema():
    m.main(event_ctx())
    call = FakeGenaiClient.models.calls[0]
    assert call["model"] == "gemini-3.8-flash"
    assert "<<<LOG_START>>>" in call["contents"] and "<<<LOG_END>>>" in call["contents"]
    assert "185.220.101.47" in call["contents"]
    cfg = call["config"]
    assert cfg.response_mime_type == "application/json"
    assert cfg.response_json_schema["properties"]["severity"]["enum"] == m.SEVERITIES
    assert "UNTRUSTED" in cfg.system_instruction
    assert cfg.temperature is None


def test_model_override(monkeypatch):
    monkeypatch.setenv("GEMINI_MODEL", "custom-model")
    m.main(event_ctx())
    assert FakeGenaiClient.models.calls[0]["model"] == "custom-model"


def test_metadata_stored_when_enabled(monkeypatch):
    monkeypatch.setenv("STORE_FILE_METADATA", "true")
    m.main(event_ctx())
    data = FakeTables.rows[0]["data"]
    assert data["file_id"] == "abc"
    assert data["file_name"] == "ssh.log"


def test_metadata_not_stored_by_default():
    m.main(event_ctx())
    assert "file_id" not in FakeTables.rows[0]["data"]


def test_custom_table_id(monkeypatch):
    monkeypatch.setenv("APPWRITE_THREAT_LOGS_ID", "6b13custom")
    m.main(event_ctx())
    assert FakeTables.rows[0]["table_id"] == "6b13custom"


# ---------------------------------------------------------------------------
# Event filtering / manual execution
# ---------------------------------------------------------------------------
def test_header_lookup_case_insensitive():
    assert m.get_header({"X-APPWRITE-EVENT": "x"}, "x-appwrite-event") == "x"
    assert m.get_header({}, "x") is None


def test_skips_non_create_event():
    out = m.main(event_ctx(event=f"buckets.{BUCKET}.files.abc.delete"))
    assert out["status"] == 200 and out["body"]["skipped"] is True
    assert FakeTables.rows == []


def test_skips_non_file_event():
    out = m.main(event_ctx(event="users.123.create"))
    assert out["body"]["skipped"] is True


def test_skips_other_bucket():
    out = m.main(event_ctx(body={"$id": "abc", "bucketId": "other", "name": "x.log"}))
    assert out["body"]["skipped"] is True
    assert FakeStorage.calls == []


def test_manual_execution_with_file_id():
    ctx = FakeContext(headers={"x-appwrite-key": "k"}, body={"fileId": "manual1"})
    out = m.main(ctx)
    assert out["status"] == 200
    assert out["body"]["file_id"] == "manual1"
    assert FakeStorage.calls == [(BUCKET, "manual1")]


def test_empty_body_does_not_crash():
    ctx = FakeContext(headers={"x-appwrite-key": "k"}, body_raises=True)
    out = m.main(ctx)
    assert out["status"] == 400
    assert out["body"]["ok"] is False


def test_empty_file_returns_422():
    FakeStorage.content = b"   \n  "
    out = m.main(event_ctx())
    assert out["status"] == 422
    assert FakeTables.rows == []


# ---------------------------------------------------------------------------
# Appwrite client config
# ---------------------------------------------------------------------------
def test_missing_key_returns_500():
    out = m.main(FakeContext(
        headers={"x-appwrite-event": f"buckets.{BUCKET}.files.abc.create"},
        body={"$id": "abc", "bucketId": BUCKET}))
    assert out["status"] == 500
    assert "API key" in out["body"]["error"]


def test_env_key_fallback(monkeypatch):
    monkeypatch.setenv("APPWRITE_API_KEY", "env-key")
    out = m.main(FakeContext(
        headers={"x-appwrite-event": f"buckets.{BUCKET}.files.abc.create"},
        body={"$id": "abc", "bucketId": BUCKET}))
    assert out["status"] == 200


# ---------------------------------------------------------------------------
# Errors and retries
# ---------------------------------------------------------------------------
def test_gemini_retries_then_succeeds(monkeypatch):
    sleeps = []
    monkeypatch.setattr(m.time, "sleep", lambda s: sleeps.append(s))
    FakeGenaiClient.models = FakeModels([RuntimeError("429"), "not json", json.dumps(GOOD_ANALYSIS)])
    out = m.main(event_ctx())
    assert out["status"] == 200
    assert sleeps == [2, 4]


def test_gemini_all_attempts_fail():
    FakeGenaiClient.models = FakeModels([RuntimeError("boom")] * 3)
    out = m.main(event_ctx())
    assert out["status"] == 500
    assert "3 attempts" in out["body"]["error"]
    assert FakeTables.rows == []


def test_missing_gemini_key(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY")
    out = m.main(event_ctx())
    assert out["status"] == 500
    assert "GEMINI_API_KEY" in out["body"]["error"]


def test_appwrite_exception_returns_500():
    FakeTables.raise_exc = AppwriteException("Unknown attribute: \"foo\"", 400, "document_invalid_structure")
    ctx = event_ctx()
    out = m.main(ctx)
    assert out["status"] == 500
    assert out["body"]["code"] == 400
    assert any("Appwrite error 400" in e for e in ctx.errors)


def test_api_key_never_logged():
    ctx = event_ctx(key="super-secret-dyn-key")
    m.main(ctx)
    assert not any("super-secret" in line for line in ctx.logs + ctx.errors)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def test_decode_utf8_utf16_latin1():
    assert m.decode_bytes("héllo".encode("utf-8")) == "héllo"
    assert m.decode_bytes("hello".encode("utf-16")) == "hello"
    assert m.decode_bytes(b"caf\xe9") == "café"


def test_truncate_log():
    text = "A" * 100 + "B" * 100
    out, removed = m.truncate_log(text, 50)
    assert removed == 150
    assert out.startswith("A" * 25) and out.endswith("B" * 25)
    assert "[TRUNCATED 150 characters]" in out
    assert m.truncate_log("short", 50) == ("short", 0)


def test_truncation_flag_in_response(monkeypatch):
    monkeypatch.setenv("MAX_LOG_CHARS", "20")
    FakeStorage.content = b"x" * 100
    out = m.main(event_ctx())
    assert out["body"]["truncated"] is True
    assert "[TRUNCATED 80 characters]" in FakeGenaiClient.models.calls[0]["contents"]


def test_normalize_analysis():
    out = m.normalize_analysis({
        "attack_type": "  SQL Injection ",
        "severity": "high",
        "source_ip": "",
        "advice": "x" * 6000,
        "extra": "dropped",
    })
    assert out == {
        "attack_type": "SQL Injection",
        "severity": "High",
        "source_ip": "Unknown",
        "advice": "x" * 5000,
    }
    assert m.normalize_analysis({"severity": "Severe"})["severity"] == "Medium"
    assert m.normalize_analysis({"source_ip": ["1.1.1.1", "2.2.2.2"]})["source_ip"] == "1.1.1.1, 2.2.2.2"
    assert set(m.normalize_analysis(None)) == {"attack_type", "severity", "source_ip", "advice"}
    assert len(m.normalize_analysis({"attack_type": "a" * 300})["attack_type"]) == 255
