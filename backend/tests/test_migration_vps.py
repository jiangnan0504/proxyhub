"""VPS 迁移测试：加表、索引与可回滚性。"""

from __future__ import annotations

from pathlib import Path

from alembic import command
from sqlalchemy import create_engine, inspect

from app.db.alembic_utils import build_alembic_config, get_database_revision, get_head_revision

VPS_TABLES = {"vps_servers", "vps_panels", "vps_certificates", "vps_operations"}


def database_url(tmp_path: Path) -> str:
    return f"sqlite:///{(tmp_path / 'vps-migration.db').as_posix()}"


def test_vps_migration_creates_tables_and_indexes(tmp_path: Path) -> None:
    url = database_url(tmp_path)
    config = build_alembic_config(url)
    command.upgrade(config, "head")

    engine = create_engine(url, future=True)
    try:
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        assert VPS_TABLES <= tables

        server_columns = {column["name"] for column in inspector.get_columns("vps_servers")}
        assert {
            "name",
            "host",
            "ssh_port",
            "ssh_user",
            "auth_method",
            "password",
            "private_key",
            "host_key_fingerprint",
            "status",
        } <= server_columns

        panel_columns = {column["name"] for column in inspector.get_columns("vps_panels")}
        assert {"server_id", "kind", "port", "web_base_path", "password", "status"} <= panel_columns

        cert_columns = {column["name"] for column in inspector.get_columns("vps_certificates")}
        assert {"domain", "cert_path", "key_path", "not_after", "fingerprint"} <= cert_columns

        operation_indexes = {
            index["name"] for index in inspector.get_indexes("vps_operations")
        }
        assert "ix_vps_operations_idempotency_key" in operation_indexes

        with engine.connect() as connection:
            assert get_database_revision(connection) == get_head_revision()
    finally:
        engine.dispose()

    command.downgrade(config, "0007_admin_settings")
    engine = create_engine(url, future=True)
    try:
        remaining = set(inspect(engine).get_table_names())
        assert not (VPS_TABLES & remaining)
        with engine.connect() as connection:
            assert get_database_revision(connection) == "0007_admin_settings"
    finally:
        engine.dispose()
