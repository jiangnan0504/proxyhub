"""pytest 公共夹具。

测试使用独立的临时目录与临时 SQLite 数据库，
并通过真实的 Alembic 迁移脚本初始化 schema。
"""

from __future__ import annotations

import base64
import hashlib
import os
import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

# 必须在导入应用代码之前设置好环境变量，避免应用使用默认的 data/logs 目录
TEST_ROOT = Path(tempfile.mkdtemp(prefix="proxyhub-tests-"))
DATABASE_URL = f"sqlite:///{(TEST_ROOT / 'proxyhub-test.db').as_posix()}"
ADMIN_PASSWORD = "test-admin-password"

os.environ["PROXYHUB_ENVIRONMENT"] = "test"
os.environ["PROXYHUB_DATABASE_URL"] = DATABASE_URL
os.environ["PROXYHUB_DATA_DIR"] = str(TEST_ROOT / "data")
os.environ["PROXYHUB_LOG_DIR"] = str(TEST_ROOT / "logs")
os.environ["PROXYHUB_BACKUP_DIR"] = str(TEST_ROOT / "backups")
os.environ["PROXYHUB_LOG_LEVEL"] = "WARNING"
# 管理接口认证：测试固定使用一个口令，客户端夹具会自动登录
os.environ["PROXYHUB_ADMIN_PASSWORD"] = ADMIN_PASSWORD
os.environ["PROXYHUB_SECRET_KEY"] = "test-secret-key-do-not-use-in-production"
# 实测上报令牌：测试固定值
os.environ["PROXYHUB_CLASH_REPORT_TOKEN"] = "test-clash-report-token"
# 敏感数据加密：测试固定使用一把确定性的 Fernet 密钥（仅用于测试，绝不可用于生产）
TEST_ENCRYPTION_KEY = base64.urlsafe_b64encode(
    hashlib.sha256(b"proxyhub-test-encryption-key").digest()
).decode("ascii")
os.environ["PROXYHUB_ENCRYPTION_KEY"] = TEST_ENCRYPTION_KEY
# 后台调度器在测试中默认关闭：测试通过直接调用 tick() 做确定性验证，
# 避免真实线程在用例之间发起抓取或留下跨用例状态。
os.environ["PROXYHUB_SCHEDULER_ENABLED"] = "false"


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """测试结束后清理临时目录。"""
    from app.db.session import reset_database_state

    reset_database_state()
    shutil.rmtree(TEST_ROOT, ignore_errors=True)


@pytest.fixture(scope="session")
def database_url() -> str:
    return DATABASE_URL


@pytest.fixture(scope="session")
def settings():
    from app.core.config import get_settings

    return get_settings()


@pytest.fixture(scope="session")
def engine(database_url: str):
    from app.db.session import get_engine

    return get_engine()


@pytest.fixture(scope="session", autouse=True)
def migrated_database(database_url: str) -> Iterator[str]:
    """使用真实迁移脚本初始化测试数据库。"""
    from alembic import command

    from app.db.alembic_utils import build_alembic_config

    command.upgrade(build_alembic_config(database_url), "head")
    yield database_url


@pytest.fixture(autouse=True)
def clean_tables(migrated_database: str, engine) -> Iterator[None]:
    """每个用例开始前清空业务表，保证用例之间互不干扰。"""
    with engine.begin() as connection:
        connection.exec_driver_sql("DELETE FROM vps_operations")
        connection.exec_driver_sql("DELETE FROM vps_camouflage_sites")
        connection.exec_driver_sql("DELETE FROM vps_certificates")
        connection.exec_driver_sql("DELETE FROM vps_panels")
        connection.exec_driver_sql("DELETE FROM vps_servers")
        connection.exec_driver_sql("DELETE FROM task_runs")
        connection.exec_driver_sql("DELETE FROM admin_users")
        connection.exec_driver_sql("DELETE FROM deepseek_settings")
        connection.exec_driver_sql("DELETE FROM system_settings")
        connection.exec_driver_sql("DELETE FROM cloudflare_operations")
        connection.exec_driver_sql("DELETE FROM cloudflare_connections")
        connection.exec_driver_sql("DELETE FROM ddns_records")
        connection.exec_driver_sql("DELETE FROM node_subscriptions")
        connection.exec_driver_sql("DELETE FROM nodes")
        connection.exec_driver_sql("DELETE FROM subscriptions")
        # 配置生成策略和首次引导状态保存在 app_meta；保留订阅输出令牌等实例级状态。
        connection.exec_driver_sql(
            "DELETE FROM app_meta WHERE key IN ('mihomo_profile_v1', 'onboarding_state_v1')"
        )
    yield


@pytest.fixture(autouse=True)
def reset_runtime_doh_settings() -> Iterator[None]:
    """运行期 DoH 设置会修改共享 Settings，用例结束后恢复环境变量默认值。"""
    from app.core.config import get_settings

    settings = get_settings()
    original = (
        settings.doh_enabled,
        settings.doh_url,
        settings.doh_fallback_system_dns,
    )
    yield
    settings.doh_enabled, settings.doh_url, settings.doh_fallback_system_dns = original


@pytest.fixture
def session_factory(engine):
    from sqlalchemy.orm import sessionmaker

    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)


@pytest.fixture
def session(session_factory):
    """直接访问数据库的会话，用于断言数据库状态。"""
    db = session_factory()
    try:
        yield db
    finally:
        db.close()


class StubFetcher:
    """测试用抓取器：不访问网络，按队列返回预设内容或抛出预设错误。"""

    def __init__(self) -> None:
        self.queue: list[Any] = []
        self.calls: list[str] = []

    def queue_content(self, content: str) -> None:
        from app.services.subscription_fetcher import FetchResult

        self.queue.append(
            FetchResult(
                content=content,
                status_code=200,
                content_type="text/plain; charset=utf-8",
                masked_url="https://sub.example.com/***",
                redirects=0,
                bytes_read=len(content.encode("utf-8")),
            )
        )

    def queue_error(self, error: Exception) -> None:
        self.queue.append(error)

    def fetch(self, url: str):
        self.calls.append(url)
        if not self.queue:
            raise AssertionError("StubFetcher 未预设任何响应")
        item = self.queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


@pytest.fixture
def fetcher_stub() -> Iterator[StubFetcher]:
    """把订阅抓取器替换为测试桩。"""
    from app.main import app
    from app.services.subscription_fetcher import get_subscription_fetcher

    stub = StubFetcher()
    app.dependency_overrides[get_subscription_fetcher] = lambda: stub
    try:
        yield stub
    finally:
        app.dependency_overrides.pop(get_subscription_fetcher, None)


@pytest.fixture(scope="session")
def admin_password() -> str:
    """管理员口令（供需要显式构造登录请求的用例使用）。"""
    return ADMIN_PASSWORD


@pytest.fixture(scope="session")
def encryption_key() -> str:
    """测试用数据加密密钥（与令牌签名密钥完全独立）。"""
    return TEST_ENCRYPTION_KEY


@pytest.fixture
def anonymous_client(migrated_database: str, session_factory) -> Iterator["TestClient"]:
    """未携带任何凭据的 TestClient，用于认证边界测试。"""
    from fastapi.testclient import TestClient

    from app.db.session import get_db
    from app.main import app

    def override_get_db():
        session = session_factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()


def login(client: "TestClient", password: str = ADMIN_PASSWORD) -> str:
    """登录并返回令牌；失败时直接让用例失败。"""
    response = client.post("/api/auth/login", json={"password": password})
    assert response.status_code == 200, response.text
    return response.json()["token"]


@pytest.fixture
def client(anonymous_client: "TestClient") -> Iterator["TestClient"]:
    """已登录的 TestClient：大多数业务用例不需要关心认证细节。"""
    anonymous_client.headers["Authorization"] = f"Bearer {login(anonymous_client)}"
    yield anonymous_client


@pytest.fixture
def admin_headers(anonymous_client: "TestClient") -> dict[str, str]:
    """单独可用的认证头，供需要自己构造请求的用例使用。"""
    return {"Authorization": f"Bearer {login(anonymous_client)}"}


@pytest.fixture(autouse=True)
def isolated_generated_config() -> Iterator[None]:
    """每个用例前后清理生成的配置文件，避免用例之间互相影响。"""
    from app.core.config import get_settings

    target = get_settings().resolved_config_dir / "mihomo.yaml"

    def _cleanup() -> None:
        for path in (target, target.with_name(f"{target.name}.tmp")):
            if path.exists():
                path.unlink()

    _cleanup()
    try:
        yield
    finally:
        _cleanup()


@pytest.fixture(autouse=True)
def reset_refresh_lock_registry() -> Iterator[None]:
    """清空刷新锁注册表，避免用例之间互相影响。"""
    from app.services.refresh_lock import reset_refresh_locks

    reset_refresh_locks()
    yield
    reset_refresh_locks()
