"""应用配置的单元测试。"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.core.config import Settings


def test_default_database_url_uses_sqlite_in_data_dir(tmp_path: Path) -> None:
    # database_url=None 显式覆盖 PROXYHUB_DATABASE_URL，验证默认 SQLite 路径
    settings = Settings(data_dir=tmp_path, database_url=None)
    assert settings.resolved_database_url == f"sqlite:///{(tmp_path / 'proxyhub.db').as_posix()}"
    assert settings.is_sqlite is True
    assert settings.database_driver == "sqlite"


def test_explicit_database_url_wins(tmp_path: Path) -> None:
    settings = Settings(data_dir=tmp_path, database_url="sqlite:///:memory:")
    assert settings.resolved_database_url == "sqlite:///:memory:"


def test_environment_is_validated() -> None:
    with pytest.raises(ValueError):
        Settings(environment="staging")


def test_api_prefix_is_normalized() -> None:
    assert Settings(api_prefix="/api/").api_prefix == "/api"
    with pytest.raises(ValueError):
        Settings(api_prefix="api")


def test_cors_origins_are_split(tmp_path: Path) -> None:
    settings = Settings(cors_origins="http://127.0.0.1:5173, http://localhost:5173")
    assert settings.cors_origin_list == ["http://127.0.0.1:5173", "http://localhost:5173"]


def test_subscription_timeouts_have_safe_defaults(tmp_path: Path) -> None:
    """抓取超时必须有明确默认值，且总预算不小于单次读取超时。"""
    settings = Settings(data_dir=tmp_path)
    assert settings.subscription_connect_timeout > 0
    assert settings.subscription_read_timeout > 0
    assert settings.subscription_total_timeout >= settings.subscription_read_timeout
    assert settings.subscription_max_bytes > 0
    assert settings.subscription_max_redirects >= 0


def test_database_url_display_masks_credentials() -> None:
    settings = Settings(database_url="postgresql+psycopg://user:secret@db:5432/proxyhub")
    display = settings.database_url_display
    assert "secret" not in display
    assert display == "postgresql+psycopg://***@db:5432/proxyhub"


def test_ensure_directories_creates_all_paths(tmp_path: Path) -> None:
    settings = Settings(
        data_dir=tmp_path / "data",
        log_dir=tmp_path / "logs",
        backup_dir=tmp_path / "backups",
    )
    settings.ensure_directories()
    assert (tmp_path / "data").is_dir()
    assert (tmp_path / "logs").is_dir()
    assert (tmp_path / "backups").is_dir()