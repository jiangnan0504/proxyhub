"""把历史明文敏感字段就地转换为密文（第四阶段迁移的实际逻辑）。

放在这里而不是写死在 Alembic 版本文件里，是为了让"重复执行""缺少密钥""数据异常"
这些分支可以被直接测试，不必每次都通过 ``alembic upgrade`` 触发。

设计约束：
* **纯数据迁移**：密文以 JSON 字符串标量的形式写回 ``nodes.params``，
  列类型仍是 ``JSON``，表结构不变。SQLite 修改列类型要重建整张表，
  而 ``nodes`` 被 ``node_subscriptions`` 以 ``ON DELETE CASCADE`` 引用，
  重建父表会连带删除来源关系——那是不可逆的数据丢失，必须避免。
* **要么全做，要么不做**：调用方（Alembic 迁移）在事务中执行，
  任何异常都会回滚；本模块自身不做 commit。
* **可重复执行**：已经带 ``enc:v1:`` 前缀的值会被跳过，失败后可以直接重跑。
* **写后校验**：每个值加密后立即解密回读比对，防止写入损坏的密文。
* **缺少密钥时明确失败**：只要存在待处理的数据就抛错，绝不把明文留在库里，
  也绝不把密文当成明文处理。
"""

from __future__ import annotations

import json

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from app.core.crypto import (
    CredentialCipher,
    CredentialCipherError,
    EncryptionKeyMissingError,
    get_cipher,
    is_encrypted,
)

MISSING_KEY_HINT = (
    "存在需要处理的历史数据，但没有可用的数据加密密钥。"
    "请先配置 PROXYHUB_ENCRYPTION_KEY（或 PROXYHUB_ENCRYPTION_KEY_FILE）再执行迁移；"
    "本次迁移已回滚，数据库中原有数据未被修改。"
)


class EncryptionMigrationError(RuntimeError):
    """迁移无法安全完成。"""


def _cipher_for(pending: int) -> CredentialCipher | None:
    """没有待处理的数据行时不需要密钥（全新数据库可以直接升级）。"""
    if pending <= 0:
        return None
    try:
        return get_cipher()
    except EncryptionKeyMissingError as exc:
        raise EncryptionMigrationError(MISSING_KEY_HINT) from exc
    except CredentialCipherError as exc:  # 密钥存在但不可用
        raise EncryptionMigrationError(f"{MISSING_KEY_HINT}（{exc}）") from exc


def _select_rows(connection: Connection, table: str, column: str) -> list[tuple[int, object]]:
    result = connection.execute(sa.text(f"SELECT id, {column} FROM {table}"))  # noqa: S608 - 表名/列名为固定常量
    return [(row[0], row[1]) for row in result.fetchall()]


def _decode_json_column(raw: object, table: str, column: str, row_id: int) -> object:
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except ValueError as exc:
            raise EncryptionMigrationError(
                f"{table}.{column} 第 {row_id} 行不是合法的 JSON，为避免数据损坏已中止迁移"
            ) from exc
    return raw


def encrypt_json_column(connection: Connection, table: str, column: str) -> int:
    """加密存放 JSON 的列；返回实际加密的行数。"""
    pending: list[tuple[int, object]] = []
    for row_id, raw in _select_rows(connection, table, column):
        if raw is None:
            continue
        value = _decode_json_column(raw, table, column, row_id)
        if isinstance(value, str) and is_encrypted(value):
            continue  # 已是密文：重复执行时跳过
        if not isinstance(value, dict):
            raise EncryptionMigrationError(
                f"{table}.{column} 第 {row_id} 行不是预期的 JSON 对象，"
                "为避免数据损坏已中止迁移"
            )
        pending.append((row_id, value))

    cipher = _cipher_for(len(pending))
    if cipher is None:
        return 0

    for row_id, value in pending:
        encrypted = cipher.encrypt_json(value)
        if cipher.decrypt_json(encrypted) != value:
            raise EncryptionMigrationError(f"{table}.{column} 第 {row_id} 行加密后回读校验失败")
        connection.execute(
            sa.text(f"UPDATE {table} SET {column} = :value WHERE id = :id"),  # noqa: S608 - 固定常量
            {"value": json.dumps(encrypted, ensure_ascii=False), "id": row_id},
        )
    return len(pending)


def encrypt_text_column(connection: Connection, table: str, column: str) -> int:
    """加密普通文本列；返回实际加密的行数。"""
    pending: list[tuple[int, str]] = []
    for row_id, raw in _select_rows(connection, table, column):
        if raw is None or not isinstance(raw, str):
            continue
        if is_encrypted(raw):
            continue  # 已是密文：重复执行时跳过
        pending.append((row_id, raw))

    cipher = _cipher_for(len(pending))
    if cipher is None:
        return 0

    for row_id, value in pending:
        encrypted = cipher.encrypt_text(value)
        if cipher.decrypt_text(encrypted) != value:
            raise EncryptionMigrationError(f"{table}.{column} 第 {row_id} 行加密后回读校验失败")
        connection.execute(
            sa.text(f"UPDATE {table} SET {column} = :value WHERE id = :id"),  # noqa: S608 - 固定常量
            {"value": encrypted, "id": row_id},
        )
    return len(pending)


def _unwrap_json_ciphertext(raw: object) -> str | None:
    """取出 JSON 列里的密文字符串；返回 ``None`` 表示该行不是密文。

    密文以 JSON 字符串标量的形式存放，因此原始值通常形如 ``"enc:v1:..."``
    （含双引号）；这里两种形态都接受，避免把已经还原过的数据误判为密文。
    """
    if not isinstance(raw, str):
        return None  # 升级前的明文 JSON 对象/数组
    text = raw.strip()
    if not text:
        return None
    candidate: object = text
    if text.startswith('"'):
        try:
            candidate = json.loads(text)
        except ValueError:
            return None
    if isinstance(candidate, str) and is_encrypted(candidate):
        return candidate
    return None


def decrypt_json_column(connection: Connection, table: str, column: str) -> int:
    """把密文还原为明文 JSON 对象（downgrade 用）。"""
    pending: list[tuple[int, str]] = []
    for row_id, raw in _select_rows(connection, table, column):
        token = _unwrap_json_ciphertext(raw)
        if token is not None:
            pending.append((row_id, token))

    cipher = _cipher_for(len(pending))
    if cipher is None:
        return 0

    for row_id, token in pending:
        value = cipher.decrypt_json(token)
        connection.execute(
            sa.text(f"UPDATE {table} SET {column} = :value WHERE id = :id"),  # noqa: S608 - 固定常量
            {"value": json.dumps(value, ensure_ascii=False), "id": row_id},
        )
    return len(pending)


def decrypt_text_column(connection: Connection, table: str, column: str) -> int:
    """把密文还原为明文文本（downgrade 用）。"""
    pending: list[tuple[int, str]] = []
    for row_id, raw in _select_rows(connection, table, column):
        if isinstance(raw, str) and is_encrypted(raw):
            pending.append((row_id, raw))

    cipher = _cipher_for(len(pending))
    if cipher is None:
        return 0

    for row_id, token in pending:
        connection.execute(
            sa.text(f"UPDATE {table} SET {column} = :value WHERE id = :id"),  # noqa: S608 - 固定常量
            {"value": cipher.decrypt_text(token), "id": row_id},
        )
    return len(pending)


def encrypt_sensitive_columns(connection: Connection) -> tuple[int, int]:
    """升级：加密订阅地址与节点参数，返回 ``(节点数, 订阅数)``。"""
    nodes = encrypt_json_column(connection, "nodes", "params")
    subscriptions = encrypt_text_column(connection, "subscriptions", "url")
    return nodes, subscriptions


def decrypt_sensitive_columns(connection: Connection) -> tuple[int, int]:
    """降级：把订阅地址与节点参数还原为明文，返回 ``(节点数, 订阅数)``。"""
    nodes = decrypt_json_column(connection, "nodes", "params")
    subscriptions = decrypt_text_column(connection, "subscriptions", "url")
    return nodes, subscriptions