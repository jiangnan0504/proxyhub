"""Alembic 配置与版本查询的公共入口。

alembic/env.py、健康检查接口和测试都通过这里获取 Alembic 配置，
避免脚本路径、数据库地址在多处重复定义。
"""

from __future__ import annotations

from functools import lru_cache

from alembic.config import Config as AlembicConfig
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy.engine import Connection

from app.core.config import BACKEND_DIR, get_settings


def build_alembic_config(database_url: str | None = None) -> AlembicConfig:
    """构造 Alembic 配置对象。"""
    settings = get_settings()
    config = AlembicConfig(str(BACKEND_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    url = database_url or settings.resolved_database_url
    # ConfigParser 会把 % 当作插值符号，需要转义
    config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return config


@lru_cache
def get_head_revision() -> str | None:
    """迁移脚本中的最新版本号。"""
    script = ScriptDirectory.from_config(build_alembic_config())
    return script.get_current_head()


def get_database_revision(connection: Connection) -> str | None:
    """数据库中记录的当前版本号，未初始化时返回 None。"""
    return MigrationContext.configure(connection).get_current_revision()