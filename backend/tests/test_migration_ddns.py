"""第四阶段 D 迁移测试（0004 → 0005）。

全部在临时 SQLite 数据库上执行，不触碰真实 ``data/proxyhub.db``，也不访问网络。
"""

from __future__ import annotations

from pathlib import Path

import sqlalchemy as sa
from alembic import command
from sqlalchemy import create_engine, inspect

from app.db.alembic_utils import build_alembic_config, get_database_revision, get_head_revision

EXISTING_MESSAGE = "升级前任务日志"


def database_url(tmp_path: Path) -> str:
    return f"sqlite:///{(tmp_path / 'migration-ddns.db').as_posix()}"


def insert_existing_task(url: str) -> None:
    engine = create_engine(url, future=True)
    try:
        with engine.begin() as connection:
            connection.execute(
                sa.text(
                    "INSERT INTO task_runs (task_type, trigger, status, started_at, message)"
                    " VALUES ('subscription_refresh', 'manual', 'success', :now, :message)"
                ),
                {"now": "2026-10-19 00:00:00.000000", "message": EXISTING_MESSAGE},
            )
    finally:
        engine.dispose()


def read_task(url: str) -> dict:
    engine = create_engine(url, future=True)
    try:
        with engine.connect() as connection:
            row = connection.execute(
                sa.text(
                    "SELECT task_type, message, ddns_record_id, ddns_record_name"
                    " FROM task_runs ORDER BY id LIMIT 1"
                )
            ).one()
        return dict(row._mapping)
    finally:
        engine.dispose()


def test_upgrade_adds_ddns_schema_and_keeps_task_history(tmp_path: Path) -> None:
    url = database_url(tmp_path)
    config = build_alembic_config(url)
    command.upgrade(config, "0004_task_scheduler")
    insert_existing_task(url)

    command.upgrade(config, "head")

    engine = create_engine(url, future=True)
    try:
        inspector = inspect(engine)
        assert "ddns_records" in inspector.get_table_names()

        task_columns = {column["name"] for column in inspector.get_columns("task_runs")}
        assert {"ddns_record_id", "ddns_record_name"} <= task_columns
        task_indexes = {item["name"] for item in inspector.get_indexes("task_runs")}
        assert "ix_task_runs_ddns_record_id" in task_indexes

        ddns_indexes = {item["name"] for item in inspector.get_indexes("ddns_records")}
        assert {
            "ix_ddns_records_provider",
            "ix_ddns_records_domain",
            "ix_ddns_records_enabled",
            "ix_ddns_records_next_sync_at",
            "ix_ddns_records_last_status",
        } <= ddns_indexes

        with engine.connect() as connection:
            assert get_database_revision(connection) == get_head_revision()
    finally:
        engine.dispose()

    row = read_task(url)
    assert row["task_type"] == "subscription_refresh"
    assert row["message"] == EXISTING_MESSAGE
    assert row["ddns_record_id"] is None
    assert row["ddns_record_name"] is None


def test_downgrade_removes_ddns_schema_only(tmp_path: Path) -> None:
    url = database_url(tmp_path)
    config = build_alembic_config(url)
    command.upgrade(config, "0004_task_scheduler")
    insert_existing_task(url)
    command.upgrade(config, "head")

    command.downgrade(config, "0004_task_scheduler")

    engine = create_engine(url, future=True)
    try:
        inspector = inspect(engine)
        assert "ddns_records" not in set(inspector.get_table_names())
        task_columns = {column["name"] for column in inspector.get_columns("task_runs")}
        assert "ddns_record_id" not in task_columns
        assert "ddns_record_name" not in task_columns
        with engine.connect() as connection:
            assert get_database_revision(connection) == "0004_task_scheduler"
    finally:
        engine.dispose()

    engine = create_engine(url, future=True)
    try:
        with engine.connect() as connection:
            row = connection.execute(
                sa.text("SELECT task_type, message FROM task_runs ORDER BY id LIMIT 1")
            ).one()
        assert row._mapping["task_type"] == "subscription_refresh"
        assert row._mapping["message"] == EXISTING_MESSAGE
    finally:
        engine.dispose()


def test_ddns_migration_is_idempotent(tmp_path: Path) -> None:
    url = database_url(tmp_path)
    config = build_alembic_config(url)
    command.upgrade(config, "head")
    command.upgrade(config, "head")

    engine = create_engine(url, future=True)
    try:
        with engine.connect() as connection:
            assert get_database_revision(connection) == get_head_revision()
        assert "ddns_records" in inspect(engine).get_table_names()
    finally:
        engine.dispose()
