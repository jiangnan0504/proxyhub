"""数据库引擎与会话管理。"""

from __future__ import annotations

import weakref
from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings

# 进程内创建过的全部引擎。恢复流程需要替换数据库文件，必须确保**没有任何**
# 连接（包括历史上被缓存过、后来被替换掉的引擎所持有的连接）还开着，
# 否则在 Windows 上会因文件被占用而失败，在类 Unix 上会留下指向旧 inode 的连接。
_created_engines: "weakref.WeakSet[Engine]" = weakref.WeakSet()


def _configure_sqlite_connection(dbapi_connection, _connection_record) -> None:
    """为 SQLite 启用外键约束与 WAL 日志模式。"""
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
    finally:
        cursor.close()


@lru_cache
def get_engine() -> Engine:
    """创建（并缓存）数据库引擎。"""
    settings = get_settings()
    connect_args: dict[str, object] = {}
    if settings.is_sqlite:
        # FastAPI 在多个线程中复用连接，需要关闭 SQLite 的线程检查
        connect_args["check_same_thread"] = False

    engine = create_engine(
        settings.resolved_database_url,
        connect_args=connect_args,
        pool_pre_ping=True,
        future=True,
        # 数据库异常信息默认会把绑定参数一起打印出来，而订阅地址与节点凭据正是
        # 通过绑定参数写入的。开启后异常与日志里只出现占位符，不出现参数值。
        hide_parameters=True,
    )
    if settings.is_sqlite:
        event.listen(engine, "connect", _configure_sqlite_connection)
    _created_engines.add(engine)
    return engine


@lru_cache
def get_session_factory() -> sessionmaker[Session]:
    """创建（并缓存）会话工厂。"""
    return sessionmaker(bind=get_engine(), autoflush=False, expire_on_commit=False, future=True)


def get_db() -> Iterator[Session]:
    """FastAPI 依赖：提供请求级别的数据库会话。"""
    session_factory = get_session_factory()
    session = session_factory()
    try:
        yield session
    finally:
        session.close()


def reset_database_state() -> None:
    """释放全部引擎并清除缓存。

    用于测试，以及"恢复备份前后必须确保没有连接仍指向旧数据库文件"的维护流程：
    这里会把进程内创建过的所有引擎都 dispose 掉（而不仅仅是当前缓存的那一个），
    避免历史引擎的连接池继续占着数据库文件。
    """
    if get_session_factory.cache_info().currsize:
        session_factory = get_session_factory()
        session_factory.kw.clear()
    get_session_factory.cache_clear()

    engines = list(_created_engines)
    if get_engine.cache_info().currsize:
        cached = get_engine()
        if cached not in engines:
            engines.append(cached)
    for engine in engines:
        try:
            engine.dispose()
        except Exception:  # noqa: BLE001 - 释放失败不应阻塞后续流程
            continue
    get_engine.cache_clear()