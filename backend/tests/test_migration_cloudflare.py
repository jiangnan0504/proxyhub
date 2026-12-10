"""Cloudflare 迁移测试：加表、索引与可回滚性。"""

from __future__ import annotations

from pathlib import Path

import sqlalchemy as sa
from alembic import command
from sqlalchemy import create_engine, inspect

from app.db.alembic_utils import build_alembic_config, get_database_revision, get_head_revision


def database_url(tmp_path: Path) -> str:
    return f"sqlite:///{(tmp_path / 'cloudflare-migration.db').as_posix()}"


def test_cloudflare_migration_creates_tables(tmp_path: Path) -> None:
    url = database_url(tmp_path)
    config = build_alembic_config(url)
    command.upgrade(config, "head")

    engine = create_engine(url, future=True)
    try:
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        assert {"cloudflare_connections", "cloudflare_operations"} <= tables

        connection_columns = {
            column["name"]: column for column in inspector.get_columns("cloudflare_connections")
        }
        assert set(connection_columns) == {
            "id",
            "zone_name",
            "zone_id",
            "api_token",
            "verified_at",
            "last_error",
            "created_at",
            "updated_at",
        }
        # 加密列在数据库层仍是 TEXT，密文由 SQLAlchemy 类型负责。
        assert isinstance(connection_columns["api_token"]["type"], sa.Text)

        operation_indexes = {
            item["name"] for item in inspector.get_indexes("cloudflare_operations")
        }
        assert {"ix_cloudflare_operations_action", "ix_cloudflare_operations_status"} <= (
            operation_indexes
        )

        with engine.connect() as connection:
            assert get_database_revision(connection) == get_head_revision()
    finally:
        engine.dispose()


def test_cloudflare_migration_can_downgrade(tmp_path: Path) -> None:
    url = database_url(tmp_path)
    config = build_alembic_config(url)
    command.upgrade(config, "head")
    command.downgrade(config, "0005_ddns")

    engine = create_engine(url, future=True)
    try:
        tables = set(inspect(engine).get_table_names())
        assert "cloudflare_connections" not in tables
        assert "cloudflare_operations" not in tables
        with engine.connect() as connection:
            assert get_database_revision(connection) == "0005_ddns"
    finally:
        engine.dispose()
