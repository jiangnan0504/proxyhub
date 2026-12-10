"""Alembic 迁移环境。

数据库地址的取值顺序：
1. 调用方显式设置（命令行 ``-x db_url=...`` 或 programmatic ``set_main_option``）
2. 应用配置 ``PROXYHUB_DATABASE_URL`` / 默认 SQLite 路径
"""

from __future__ import annotations

import logging
import sys
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from app.core.config import get_settings
from app.db.base import Base
from app.models import AppMeta  # noqa: F401 - 导入以注册表结构

config = context.config
settings = get_settings()
settings.ensure_directories()


def _configure_logging() -> None:
    """让 alembic 的日志在 CLI 与容器日志中可见，且不覆盖应用自身的日志配置。"""
    logger = logging.getLogger("alembic")
    if not logger.handlers:
        handler = logging.StreamHandler(stream=sys.stdout)
        handler.setFormatter(logging.Formatter("%(levelname)-8s [alembic] %(message)s"))
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)


def _resolve_database_url() -> str:
    command_line_url = context.get_x_argument(as_dictionary=True).get("db_url")
    if command_line_url:
        return command_line_url
    configured_url = config.get_main_option("sqlalchemy.url")
    if configured_url:
        return configured_url
    return settings.resolved_database_url


def run_migrations_offline() -> None:
    """离线模式：仅生成 SQL，不建立连接。"""
    context.configure(
        url=_resolve_database_url(),
        target_metadata=Base.metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        render_as_batch=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """在线模式：建立连接并执行迁移。"""
    section = config.get_section(config.config_ini_section, {})
    section["sqlalchemy.url"] = _resolve_database_url()
    connectable = engine_from_config(
        section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
        future=True,
        # 迁移会写订阅地址与节点凭据，异常信息里不应带出绑定参数
        hide_parameters=True,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=Base.metadata,
            compare_type=True,
            render_as_batch=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if config.config_file_name is not None and config.attributes.get("configure_logger", False):
    fileConfig(config.config_file_name)

_configure_logging()

if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()