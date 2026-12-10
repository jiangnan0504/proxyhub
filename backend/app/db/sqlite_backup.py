"""SQLite 一致性快照与只读校验（第四阶段 C）。

为什么不能"直接复制 .db 文件"：
    数据库以 WAL 模式运行，已提交的数据可能仍留在 -wal 文件里，
    甚至还在页缓存中尚未落盘。直接复制主数据库文件会得到一个
    "看起来正常、实际缺数据"或者干脆损坏的快照。
    因此备份必须走 SQLite 自己的在线备份 API（sqlite3.Connection.backup）：
    它在一个读事务里读出一致性快照，并把 WAL 中已提交的内容一并合并进来，
    这是 SQLite 官方推荐的备份方式，也是本模块唯一使用的方式。

本模块只做三类事：
* snapshot_database：用在线备份 API 生成一致性快照文件。
* integrity_report / read_revision：校验快照完整性与迁移版本。
* collect_encrypted_payloads：取出快照里的全部密文，
  供恢复前做"真实解密验证"（只比指纹或只检查密钥存在都不算验证）。

本模块不对源数据库做任何写操作：源库始终以只读语义被访问。
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path

BUSY_TIMEOUT_SECONDS = 30.0

# 存放敏感数据的 (表名, 列名)：恢复前必须逐个尝试解密
ENCRYPTED_TEXT_COLUMNS: tuple[tuple[str, str], ...] = (
    ("subscriptions", "url"),
    # DDNS 探测地址可能带有探测服务的访问令牌
    ("ddns_records", "probe_url"),
    # VPS 的 SSH 密码/私钥与 3x-ui 面板密码使用同一套 Fernet 加密
    ("vps_servers", "password"),
    ("vps_servers", "private_key"),
    ("vps_panels", "password"),
)
ENCRYPTED_JSON_COLUMNS: tuple[tuple[str, str], ...] = (
    ("nodes", "params"),
    # 真实 DNS 适配器的 AccessKey / API Token 等凭据
    ("ddns_records", "provider_config"),
)

ENCRYPTED_PREFIX = "enc:v1:"


@dataclass(frozen=True)
class EncryptedPayload:
    """快照中的一处密文。"""

    table: str
    column: str
    row_id: int
    value: str
    is_json: bool


def _connect(path: Path, *, readonly: bool = False) -> sqlite3.Connection:
    """打开数据库连接；只读模式仅用于校验，不会写回源库。"""
    if readonly:
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=BUSY_TIMEOUT_SECONDS)
    else:
        connection = sqlite3.connect(str(path), timeout=BUSY_TIMEOUT_SECONDS)
    connection.execute(f"PRAGMA busy_timeout={int(BUSY_TIMEOUT_SECONDS * 1000)}")
    return connection


def snapshot_database(source: Path, destination: Path) -> None:
    """用 SQLite 在线备份 API 生成一致性快照。

    失败时删除半成品目标文件，绝不留下"看起来像备份、其实是残片"的文件。
    """
    if not source.is_file():
        raise FileNotFoundError(f"数据库文件不存在：{source.name}")

    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        destination.unlink()

    source_connection = _connect(source)
    target_connection: sqlite3.Connection | None = None
    try:
        target_connection = sqlite3.connect(str(destination), timeout=BUSY_TIMEOUT_SECONDS)
        source_connection.backup(target_connection)
        target_connection.commit()
        # 快照必须是一个"自包含的单文件"：把日志模式切回 DELETE 并完整落盘，
        # 这样归档里只会有一个 .db，不会带上 -wal / -shm 伴生文件。
        target_connection.execute("PRAGMA journal_mode=DELETE")
        target_connection.commit()
        target_connection.execute("VACUUM")
        target_connection.commit()
    except Exception:
        if target_connection is not None:
            target_connection.close()
            target_connection = None
        if destination.exists():
            destination.unlink()
        raise
    finally:
        if target_connection is not None:
            target_connection.close()
        source_connection.close()

    if not destination.is_file() or destination.stat().st_size == 0:
        raise RuntimeError("SQLite 快照生成失败：目标文件为空")


def integrity_report(database: Path) -> str:
    """返回 PRAGMA integrity_check 的结果；正常时为 ok。"""
    connection = _connect(database, readonly=True)
    try:
        rows = connection.execute("PRAGMA integrity_check").fetchall()
    finally:
        connection.close()
    report = "; ".join(str(row[0]) for row in rows if row and row[0] is not None)
    return report or "unknown"


def table_exists(database: Path, table: str) -> bool:
    connection = _connect(database, readonly=True)
    try:
        row = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type IN ('table', 'view') AND name = ?", (table,)
        ).fetchone()
    finally:
        connection.close()
    return row is not None


def read_revision(database: Path) -> str | None:
    """读取快照中的 Alembic 版本号；未初始化时返回 None。"""
    if not table_exists(database, "alembic_version"):
        return None
    connection = _connect(database, readonly=True)
    try:
        row = connection.execute("SELECT version_num FROM alembic_version").fetchone()
    except sqlite3.DatabaseError:
        return None
    finally:
        connection.close()
    return str(row[0]) if row and row[0] is not None else None


def count_rows(database: Path, table: str) -> int:
    """统计表行数；表不存在时返回 0（便于兼容旧快照）。"""
    if not table_exists(database, table):
        return 0
    connection = _connect(database, readonly=True)
    try:
        row = connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()  # noqa: S608 - 表名为常量
    finally:
        connection.close()
    return int(row[0]) if row else 0


def table_columns(database: Path, table: str) -> set[str]:
    if not table_exists(database, table):
        return set()
    connection = _connect(database, readonly=True)
    try:
        rows = connection.execute(f"PRAGMA table_info({table})").fetchall()  # noqa: S608 - 表名为常量
    finally:
        connection.close()
    return {str(row[1]) for row in rows}


def unwrap_json_ciphertext(raw: object) -> str | None:
    """取出 JSON 列里的密文字符串；返回 None 表示该行不是密文。

    密文以 JSON 字符串标量的形式落库，因此原始值通常形如带双引号的
    enc:v1:... 字符串；两种形态都接受，避免把已经还原过的数据误判为密文。
    """
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    candidate: object = text
    if text.startswith('"'):
        try:
            candidate = json.loads(text)
        except ValueError:
            return None
    if isinstance(candidate, str) and candidate.startswith(ENCRYPTED_PREFIX):
        return candidate
    return None


def collect_encrypted_payloads(database: Path) -> list[EncryptedPayload]:
    """列出快照里所有密文，供恢复前做真实解密验证。

    没有任何加密字段（空库，或第三阶段之前的明文库）时返回空列表，
    这不是错误：调用方应把"零条密文"当作合法的特殊情况处理。
    """
    payloads: list[EncryptedPayload] = []

    for table, column in ENCRYPTED_TEXT_COLUMNS:
        if column not in table_columns(database, table):
            continue
        connection = _connect(database, readonly=True)
        try:
            rows = connection.execute(
                f"SELECT id, {column} FROM {table}"  # noqa: S608 - 表名与列名为常量
            ).fetchall()
        finally:
            connection.close()
        for row_id, raw in rows:
            if isinstance(raw, str) and raw.startswith(ENCRYPTED_PREFIX):
                payloads.append(
                    EncryptedPayload(
                        table=table, column=column, row_id=int(row_id), value=raw, is_json=False
                    )
                )

    for table, column in ENCRYPTED_JSON_COLUMNS:
        if column not in table_columns(database, table):
            continue
        connection = _connect(database, readonly=True)
        try:
            rows = connection.execute(
                f"SELECT id, {column} FROM {table}"  # noqa: S608 - 表名与列名为常量
            ).fetchall()
        finally:
            connection.close()
        for row_id, raw in rows:
            token = unwrap_json_ciphertext(raw)
            if token is not None:
                payloads.append(
                    EncryptedPayload(
                        table=table, column=column, row_id=int(row_id), value=token, is_json=True
                    )
                )

    return payloads
