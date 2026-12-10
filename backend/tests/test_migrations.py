"""数据库迁移测试：在独立数据库上验证 upgrade / downgrade。"""

from __future__ import annotations

from pathlib import Path

from alembic import command
from sqlalchemy import UniqueConstraint, create_engine, inspect


def _database_url(tmp_path: Path) -> str:
    return f"sqlite:///{(tmp_path / 'migration-test.db').as_posix()}"


def test_upgrade_head_creates_schema(tmp_path: Path) -> None:
    from app.db.alembic_utils import build_alembic_config, get_database_revision, get_head_revision

    database_url = _database_url(tmp_path)
    command.upgrade(build_alembic_config(database_url), "head")

    engine = create_engine(database_url, future=True)
    try:
        inspector = inspect(engine)
        assert "app_meta" in inspector.get_table_names()
        assert "alembic_version" in inspector.get_table_names()

        with engine.connect() as connection:
            revision = get_database_revision(connection)
        assert revision == get_head_revision()

        with engine.connect() as connection:
            keys = {row[0] for row in connection.exec_driver_sql("SELECT key FROM app_meta")}
        assert "initialized_at" in keys
    finally:
        engine.dispose()


def test_downgrade_and_upgrade_again(tmp_path: Path) -> None:
    from app.db.alembic_utils import build_alembic_config

    database_url = _database_url(tmp_path)
    config = build_alembic_config(database_url)

    command.upgrade(config, "head")
    command.downgrade(config, "base")

    engine = create_engine(database_url, future=True)
    try:
        assert "app_meta" not in inspect(engine).get_table_names()
    finally:
        engine.dispose()

    command.upgrade(config, "head")
    engine = create_engine(database_url, future=True)
    try:
        assert "app_meta" in inspect(engine).get_table_names()
    finally:
        engine.dispose()

def test_migration_schema_matches_models(tmp_path: Path) -> None:
    """迁移生成的表结构必须与 ORM 模型一致，防止漏写迁移。"""
    from app.db.alembic_utils import build_alembic_config
    from app.db.base import Base
    import app.models  # noqa: F401 - 导入以注册全部模型

    database_url = _database_url(tmp_path)
    command.upgrade(build_alembic_config(database_url), "head")

    engine = create_engine(database_url, future=True)
    try:
        inspector = inspect(engine)
        migrated_tables = set(inspector.get_table_names()) - {"alembic_version"}
        assert migrated_tables == set(Base.metadata.tables)

        for table_name, table in Base.metadata.tables.items():
            migrated_columns = {column["name"] for column in inspector.get_columns(table_name)}
            assert migrated_columns == {column.name for column in table.columns}, table_name

            # 索引（含唯一索引）也必须一致，否则去重等约束可能悄悄缺失
            model_indexes = {
                index.name: (bool(index.unique), tuple(sorted(column.name for column in index.columns)))
                for index in table.indexes
            }
            migrated_indexes = {
                item["name"]: (bool(item.get("unique", False)), tuple(sorted(item["column_names"])))
                for item in inspector.get_indexes(table_name)
            }
            assert migrated_indexes == model_indexes, f"{table_name} 索引不一致"

            # 显式唯一约束（例如 node_subscriptions 的来源组合唯一）
            model_unique = {
                tuple(sorted(column.name for column in constraint.columns))
                for constraint in table.constraints
                if isinstance(constraint, UniqueConstraint)
            }
            migrated_unique = {
                tuple(sorted(item["column_names"])) for item in inspector.get_unique_constraints(table_name)
            }
            assert migrated_unique == model_unique, f"{table_name} 唯一约束不一致"
    finally:
        engine.dispose()