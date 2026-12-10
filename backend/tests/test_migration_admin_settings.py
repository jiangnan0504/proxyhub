"""管理员账户与运行期设置迁移测试。"""

from __future__ import annotations

from pathlib import Path

from alembic import command
from sqlalchemy import create_engine, inspect

from app.db.alembic_utils import build_alembic_config, get_database_revision, get_head_revision


def database_url(tmp_path: Path) -> str:
    return f"sqlite:///{(tmp_path / 'admin-settings-migration.db').as_posix()}"


def test_admin_settings_migration_creates_tables(tmp_path: Path) -> None:
    url = database_url(tmp_path)
    config = build_alembic_config(url)
    command.upgrade(config, "head")

    engine = create_engine(url, future=True)
    try:
        inspector = inspect(engine)
        assert {"admin_users", "system_settings", "deepseek_settings"} <= set(
            inspector.get_table_names()
        )
        admin_columns = {item["name"] for item in inspector.get_columns("admin_users")}
        assert {"username", "password_hash", "credential_version"} <= admin_columns
        with engine.connect() as connection:
            assert get_database_revision(connection) == get_head_revision()
    finally:
        engine.dispose()


def test_admin_settings_migration_can_downgrade(tmp_path: Path) -> None:
    url = database_url(tmp_path)
    config = build_alembic_config(url)
    command.upgrade(config, "head")
    command.downgrade(config, "0006_cloudflare")

    engine = create_engine(url, future=True)
    try:
        tables = set(inspect(engine).get_table_names())
        assert "admin_users" not in tables
        assert "system_settings" not in tables
        with engine.connect() as connection:
            assert get_database_revision(connection) == "0006_cloudflare"
    finally:
        engine.dispose()
