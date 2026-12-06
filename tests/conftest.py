"""Shared Pytest fixtures for isolated SQLite test databases and FastAPI TestClient."""

from __future__ import annotations

from pathlib import Path
import sys
import pytest
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.config import POLICY_PATH
from app.db import AuditDatabase
from app.main import create_app
from app.safety.engine import SafetyEngine
from app.service import AuditService


@pytest.fixture()
def temp_db(tmp_path: Path) -> AuditDatabase:
    return AuditDatabase(db_path=tmp_path / "test_audit.db")


@pytest.fixture()
def safety_engine() -> SafetyEngine:
    return SafetyEngine(policy_path=POLICY_PATH)


@pytest.fixture()
def audit_service(temp_db: AuditDatabase, safety_engine: SafetyEngine) -> AuditService:
    return AuditService(db=temp_db, engine=safety_engine)


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    app = create_app(db_path=tmp_path / "api_test.db", policy_path=POLICY_PATH)
    with TestClient(app) as test_client:
        yield test_client
