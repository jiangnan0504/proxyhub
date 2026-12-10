"""第四阶段 B 迁移测试（0003 → 0004）。

全部在临时数据库上执行，**绝不触碰真实的 ``data/proxyhub.db``**。

覆盖：
* 升级到 0004 后新增列与 ``task_runs`` 表存在；
* 已有订阅数据完整保留，新增列取默认值（未启用自动刷新）；
* 迁移可重复执行；
* downgrade 能干净地移除本阶段新增的表、索引与列，且不影响既有数据。
"""

from __future__ import annotations

from pathlib import Path

import sqlalchemy as sa
from alembic import command
from sqlalchemy import create_engine, inspect

from app.db.alembic_utils import build_alembic_config, get_database_revision, get_head_revision

EXISTING_SUBSCRIPTION = "升级前就存在的机场"


def database_url(tmp_path: Path) -> str:
    return f"sqlite:///{(tmp_path / 'migration-task.db').as_posix()}"


def upgrade_to_0003(url: str) -> None:
    command.upgrade(build_alembic_config(url), "0003_encrypt_credentials")


def insert_existing_subscription(url: str) -> None:
    """在 0004 之前插入一条订阅，模拟已经在运行的实例。"""
    engine = create_engine(url, future=True)
    try:
        with engine.begin() as connection:
            connection.execute(
                sa.text(
                    "INSERT INTO subscriptions (id, name, url, enabled, last_refresh_status,"
                    " node_count, last_added, last_updated, last_removed, last_duplicate,"
                    " last_failed, created_at, updated_at)"
                    " VALUES (1, :name, 'enc:v1:legacy-ciphertext', 1, 'success', 0, 0, 0, 0, 0, 0,"
                    " :now, :now)"
                ),
                {"name": EXISTING_SUBSCRIPTION, "now": "2026-10-15 00:00:00.000000"},
            )
    finally:
        engine.dispose()


def read_subscription(url: str) -> dict:
    engine = create_engine(url, future=True)
    try:
        with engine.connect() as connection:
            row = connection.execute(
                sa.text(
                    "SELECT id, name, url, enabled, auto_refresh_enabled,"
                    " auto_refresh_interval_minutes, next_refresh_at FROM subscriptions"
                )
            ).one()
        return dict(row._mapping)
    finally:
        engine.dispose()


def test_upgrade_adds_scheduler_schema_and_keeps_data(tmp_path: Path) -> None:
    url = database_url(tmp_path)
    upgrade_to_0003(url)
    insert_existing_subscription(url)

    command.upgrade(build_alembic_config(url), "head")

    engine = create_engine(url, future=True)
    try:
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        assert "task_runs" in tables

        columns = {column["name"] for column in inspector.get_columns("subscriptions")}
        assert {"auto_refresh_enabled", "auto_refresh_interval_minutes", "next_refresh_at"} <= columns

        indexes = {item["name"] for item in inspector.get_indexes("subscriptions")}
        assert "ix_subscriptions_next_refresh_at" in indexes

        task_indexes = {item["name"] for item in inspector.get_indexes("task_runs")}
        assert {
            "ix_task_runs_task_type",
            "ix_task_runs_subscription_id",
            "ix_task_runs_status",
            "ix_task_runs_started_at",
        } <= task_indexes

        with engine.connect() as connection:
            assert get_database_revision(connection) == get_head_revision()
    finally:
        engine.dispose()

    row = read_subscription(url)
    assert row["id"] == 1
    assert row["name"] == EXISTING_SUBSCRIPTION
    assert row["url"] == "enc:v1:legacy-ciphertext"
    # 既有实例升级后默认不启用自动刷新，也不会凭空产生计划
    assert row["auto_refresh_enabled"] in (0, False)
    assert row["auto_refresh_interval_minutes"] is None
    assert row["next_refresh_at"] is None


def test_task_migration_is_idempotent(tmp_path: Path) -> None:
    """重复执行 upgrade head 不应报错，也不应改变 schema。"""
    url = database_url(tmp_path)
    config = build_alembic_config(url)
    command.upgrade(config, "head")
    command.upgrade(config, "head")

    engine = create_engine(url, future=True)
    try:
        with engine.connect() as connection:
            assert get_database_revision(connection) == get_head_revision()
        assert "task_runs" in inspect(engine).get_table_names()
    finally:
        engine.dispose()


def test_downgrade_removes_scheduler_schema_only(tmp_path: Path) -> None:
    url = database_url(tmp_path)
    config = build_alembic_config(url)
    upgrade_to_0003(url)
    insert_existing_subscription(url)
    command.upgrade(config, "head")

    command.downgrade(config, "0003_encrypt_credentials")

    engine = create_engine(url, future=True)
    try:
        inspector = inspect(engine)
        assert "task_runs" not in set(inspector.get_table_names())
        columns = {column["name"] for column in inspector.get_columns("subscriptions")}
        assert "auto_refresh_enabled" not in columns
        assert "next_refresh_at" not in columns
        with engine.connect() as connection:
            assert get_database_revision(connection) == "0003_encrypt_credentials"
    finally:
        engine.dispose()

    # 既有数据仍在（回退只丢弃本阶段新增的调度信息与任务日志）
    engine = create_engine(url, future=True)
    try:
        with engine.connect() as connection:
            row = connection.execute(
                sa.text("SELECT name, url FROM subscriptions WHERE id = 1")
            ).one()
        assert row._mapping["name"] == EXISTING_SUBSCRIPTION
        assert row._mapping["url"] == "enc:v1:legacy-ciphertext"
    finally:
        engine.dispose()