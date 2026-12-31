"""API tests for optional Firedrill playground FastAPI backend."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("fastapi", reason="Optional Firedrill playground dependency (fastapi) not installed")
pytest.importorskip("httpx", reason="Optional Firedrill playground dependency (httpx) not installed")

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "playground" / "api"))

from main import app  # noqa: E402

client = TestClient(app)


def test_health_endpoint() -> None:
    res = client.get("/api/health")
    assert res.status_code == 200
    from models import PROOFGATE_VERSION
    assert res.json() == {"status": "ok", "version": PROOFGATE_VERSION}


def test_analyze_catches_weakened_python_assertion() -> None:
    res = client.post(
        "/api/analyze",
        json={
            "language": "python",
            "filename": "tests/test_billing.py",
            "base_code": "def test_disc():\n    assert apply_discount(200, 20) == 160.0\n",
            "head_code": "def test_disc():\n    assert apply_discount(200, 20)\n",
            "pr_body": "",
            "author_type": "Bot",
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "FAILED"
    assert any(f["rule_id"] == "PG003" for f in data["findings"])
    assert data["repair_contract"]["tool"] == "proofgate"


def test_analyze_rejects_untrusted_pr_body_overrides_for_user_and_bot() -> None:
    payload = {
        "language": "python",
        "filename": "tests/test_billing.py",
        "base_code": "def test_disc():\n    assert apply_discount(200, 20) == 160.0\n",
        "head_code": "def test_disc():\n    assert apply_discount(200, 20)\n",
        "pr_body": "ProofGate-Override: PG003 | Intentional spec update approved in PR #12",
    }
    res_human = client.post("/api/analyze", json={**payload, "author_type": "User"})
    assert res_human.status_code == 200
    assert res_human.json()["status"] == "FAILED"

    res_bot = client.post("/api/analyze", json={**payload, "author_type": "Bot"})
    assert res_bot.status_code == 200
    assert res_bot.json()["status"] == "FAILED"
