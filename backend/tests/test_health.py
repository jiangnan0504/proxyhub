"""健康检查接口测试。"""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401 - 导入以注册表结构
from app.db.base import Base
from app.db.session import get_db
from app.main import app


def test_root_returns_service_info(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    body = response.json()
    assert body["app"] == "ProxyHub"
    assert body["health"] == "/api/health"


def test_health_reports_app_and_database(client: TestClient) -> None:
    response = client.get("/api/health")
    assert response.status_code == 200

    body = response.json()
    assert body["status"] == "ok"
    assert body["app"] == "ProxyHub"
    assert body["environment"] == "test"
    assert body["database"]["status"] == "ok"
    assert body["database"]["driver"] == "sqlite"
    from app.db.alembic_utils import get_head_revision

    assert body["database"]["revision"] == get_head_revision()
    assert body["uptime_seconds"] >= 0


def test_health_is_degraded_when_migrations_were_not_applied(client: TestClient, tmp_path: Path) -> None:
    """数据库表存在但没有 alembic_version（未执行迁移）时应给出明确提示。"""
    database_path = tmp_path / "no-migrations.db"
    plain_engine = create_engine(
        f"sqlite:///{database_path.as_posix()}", connect_args={"check_same_thread": False}
    )
    Base.metadata.create_all(plain_engine)
    plain_factory = sessionmaker(bind=plain_engine, autoflush=False, future=True)

    def override_get_db():
        session = plain_factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        response = client.get("/api/health")
    finally:
        app.dependency_overrides.clear()
        plain_engine.dispose()

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "degraded"
    assert body["database"]["status"] == "degraded"
    assert body["database"]["revision"] is None


def test_health_returns_503_when_database_is_unavailable(client: TestClient, tmp_path: Path) -> None:
    missing_dir = tmp_path / "no-such-dir" / "proxyhub.db"
    broken_engine = create_engine(
        f"sqlite:///{missing_dir.as_posix()}", connect_args={"check_same_thread": False}
    )
    broken_factory = sessionmaker(bind=broken_engine, autoflush=False, future=True)

    def override_get_db():
        session = broken_factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        response = client.get("/api/health")
    finally:
        app.dependency_overrides.clear()
        broken_engine.dispose()

    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "error"
    assert body["database"]["status"] == "error"
    assert body["database"]["detail"]


def test_openapi_schema_is_available(client: TestClient) -> None:
    response = client.get("/api/openapi.json")
    assert response.status_code == 200
    assert "/api/health" in response.json()["paths"]