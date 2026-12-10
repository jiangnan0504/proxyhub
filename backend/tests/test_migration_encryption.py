"""第四阶段加密迁移测试（0002 → 0003）。

全部在临时数据库上执行，**绝不触碰真实的 ``data/proxyhub.db``**。

覆盖：
* 旧库升级后数据量与来源关系不变、明文全部变成密文；
* 迁移可重复执行（幂等）；
* 缺少密钥时明确失败并保持原样（不加密、也不留半截数据）；
* 用错误密钥读不回原值（安全失败）；
* downgrade 能还原明文；
* 全新空库不需要密钥也能升级。
"""

from __future__ import annotations

import contextlib
import json
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from sqlalchemy import create_engine, inspect

from app.core.crypto import (
    ENCRYPTED_PREFIX,
    CredentialCipher,
    CredentialDecryptionError,
    generate_encryption_key,
)
from app.db.alembic_utils import build_alembic_config, get_database_revision, get_head_revision
from app.db.encryption_migration import encrypt_sensitive_columns

UUID_A = "b831381d-6324-4d53-ad4f-8cda48b30811"
PASSWORD_B = "Legacy-Trojan-Password-7f3a"
SUB_URL = "https://legacy-sub.example.com/api/v1/client/subscribe?token=legacy-token-abc123"

LEGACY_NODES = [
    (
        "节点A",
        "vless",
        "a.example.com",
        443,
        {"uuid": UUID_A, "security": "tls", "network": "ws", "ws_path": "/ws"},
        "a" * 64,
    ),
    (
        "节点B",
        "trojan",
        "b.example.com",
        8443,
        {"password": PASSWORD_B, "sni": "b.example.com"},
        "b" * 64,
    ),
]


@contextlib.contextmanager
def encryption_key_env(value: str | None) -> Iterator[None]:
    """临时切换加密密钥（``None`` 表示不配置），退出后恢复现场。"""
    from app.core.config import reset_settings_cache
    from app.core.crypto import reset_cipher_cache

    previous = os.environ.get("PROXYHUB_ENCRYPTION_KEY")
    os.environ["PROXYHUB_ENCRYPTION_KEY"] = "" if value is None else value
    reset_settings_cache()
    reset_cipher_cache()
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("PROXYHUB_ENCRYPTION_KEY", None)
        else:
            os.environ["PROXYHUB_ENCRYPTION_KEY"] = previous
        reset_settings_cache()
        reset_cipher_cache()


def database_url(tmp_path: Path) -> str:
    return f"sqlite:///{(tmp_path / 'migration-encryption.db').as_posix()}"


def insert_legacy_rows(url: str) -> None:
    """直接写入明文数据，模拟第四阶段之前就已经在运行的实例。"""
    engine = create_engine(url, future=True)
    try:
        with engine.begin() as connection:
            connection.execute(
                sa.text(
                    "INSERT INTO subscriptions (id, name, url, enabled, last_refresh_status,"
                    " node_count, last_added, last_updated, last_removed, last_duplicate,"
                    " last_failed, created_at, updated_at)"
                    " VALUES (1, '旧机场', :url, 1, 'success', 2, 2, 0, 0, 0, 0, :now, :now)"
                ),
                {"url": SUB_URL, "now": "2026-10-15 00:00:00.000000"},
            )
            for index, (name, protocol, server, port, params, fingerprint) in enumerate(
                LEGACY_NODES, start=1
            ):
                connection.execute(
                    sa.text(
                        "INSERT INTO nodes (id, name, protocol, server, port, params, remark,"
                        " enabled, origin, manual_override, fingerprint, created_at, updated_at)"
                        " VALUES (:id, :name, :protocol, :server, :port, :params, NULL, 1,"
                        " 'subscription', 0, :fingerprint, :now, :now)"
                    ),
                    {
                        "id": index,
                        "name": name,
                        "protocol": protocol,
                        "server": server,
                        "port": port,
                        "params": json.dumps(params, ensure_ascii=False),
                        "fingerprint": fingerprint,
                        "now": "2026-10-15 00:00:00.000000",
                    },
                )
                connection.execute(
                    sa.text(
                        "INSERT INTO node_subscriptions (node_id, subscription_id, last_seen_at)"
                        " VALUES (:node, 1, :now)"
                    ),
                    {"node": index, "now": "2026-10-15 00:00:00.000000"},
                )
    finally:
        engine.dispose()


def read_all(url: str) -> dict[str, list[dict]]:
    engine = create_engine(url, future=True)
    try:
        with engine.connect() as connection:
            return {
                "nodes": [
                    dict(row._mapping)
                    for row in connection.execute(
                        sa.text("SELECT id, protocol, params FROM nodes ORDER BY id")
                    )
                ],
                "subscriptions": [
                    dict(row._mapping)
                    for row in connection.execute(
                        sa.text("SELECT id, url FROM subscriptions ORDER BY id")
                    )
                ],
                "links": [
                    tuple(row)
                    for row in connection.execute(
                        sa.text(
                            "SELECT node_id, subscription_id FROM node_subscriptions"
                            " ORDER BY node_id, subscription_id"
                        )
                    )
                ],
            }
    finally:
        engine.dispose()


def test_upgrade_encrypts_existing_rows_and_preserves_data(
    tmp_path: Path, encryption_key: str
) -> None:
    url = database_url(tmp_path)
    config = build_alembic_config(url)
    command.upgrade(config, "0002_nodes_subscriptions")
    insert_legacy_rows(url)

    before = read_all(url)
    with encryption_key_env(encryption_key):
        command.upgrade(config, "head")

    after = read_all(url)

    # 数据量与来源关系完全不变
    assert len(after["nodes"]) == len(before["nodes"]) == 2
    assert len(after["subscriptions"]) == 1
    assert after["links"] == before["links"] == [(1, 1), (2, 1)]

    engine = create_engine(url, future=True)
    try:
        tables = set(inspect(engine).get_table_names())
        assert {"nodes", "subscriptions", "node_subscriptions"} <= tables
        with engine.connect() as connection:
            assert get_database_revision(connection) == get_head_revision()
    finally:
        engine.dispose()

    # 明文全部变成密文
    cipher = CredentialCipher.from_key(encryption_key)
    for row in after["nodes"]:
        stored = json.loads(row["params"])
        assert isinstance(stored, str) and stored.startswith(ENCRYPTED_PREFIX)
    assert after["subscriptions"][0]["url"].startswith(ENCRYPTED_PREFIX)

    # 明文一个字节都不该留在库里
    assert UUID_A not in after["nodes"][0]["params"]
    assert PASSWORD_B not in after["nodes"][1]["params"]
    assert "legacy-token-abc123" not in after["subscriptions"][0]["url"]

    # 正确密钥可以完整还原
    restored_first = cipher.decrypt_json(json.loads(after["nodes"][0]["params"]))
    restored_second = cipher.decrypt_json(json.loads(after["nodes"][1]["params"]))
    assert restored_first["uuid"] == UUID_A
    assert restored_first["ws_path"] == "/ws"
    assert restored_second["password"] == PASSWORD_B
    assert cipher.decrypt_text(after["subscriptions"][0]["url"]) == SUB_URL


def test_encryption_step_is_idempotent(tmp_path: Path, encryption_key: str) -> None:
    url = database_url(tmp_path)
    config = build_alembic_config(url)
    command.upgrade(config, "0002_nodes_subscriptions")
    insert_legacy_rows(url)
    with encryption_key_env(encryption_key):
        command.upgrade(config, "head")

    first_pass = read_all(url)

    engine = create_engine(url, future=True)
    try:
        with encryption_key_env(encryption_key):
            with engine.begin() as connection:
                # 已经加密过的数据不会被重复加密，也不会被改写
                assert encrypt_sensitive_columns(connection) == (0, 0)
    finally:
        engine.dispose()

    assert read_all(url) == first_pass


def test_missing_key_aborts_and_leaves_data_untouched(tmp_path: Path) -> None:
    url = database_url(tmp_path)
    config = build_alembic_config(url)
    command.upgrade(config, "0002_nodes_subscriptions")
    insert_legacy_rows(url)
    before = read_all(url)

    with encryption_key_env(None):
        with pytest.raises(Exception) as excinfo:
            command.upgrade(config, "head")

    assert "PROXYHUB_ENCRYPTION_KEY" in str(excinfo.value)

    # 版本没变、数据没变，也没有进行到一半的加密
    assert read_all(url) == before
    engine = create_engine(url, future=True)
    try:
        with engine.connect() as connection:
            assert get_database_revision(connection) == "0002_nodes_subscriptions"
    finally:
        engine.dispose()


def test_fresh_database_upgrades_without_key(tmp_path: Path) -> None:
    """全新空库没有需要加密的数据，不配置密钥也应该能升级到最新版本。"""
    url = database_url(tmp_path)
    with encryption_key_env(None):
        command.upgrade(build_alembic_config(url), "head")

    engine = create_engine(url, future=True)
    try:
        with engine.connect() as connection:
            assert get_database_revision(connection) == get_head_revision()
        assert "nodes" in inspect(engine).get_table_names()
    finally:
        engine.dispose()


def test_another_key_cannot_read_migrated_data(tmp_path: Path, encryption_key: str) -> None:
    url = database_url(tmp_path)
    config = build_alembic_config(url)
    command.upgrade(config, "0002_nodes_subscriptions")
    insert_legacy_rows(url)
    with encryption_key_env(encryption_key):
        command.upgrade(config, "head")

    stored = read_all(url)
    other = CredentialCipher.from_key(generate_encryption_key())

    with pytest.raises(CredentialDecryptionError):
        other.decrypt_text(stored["subscriptions"][0]["url"])
    with pytest.raises(CredentialDecryptionError):
        other.decrypt_json(json.loads(stored["nodes"][0]["params"]))


def test_downgrade_restores_plaintext(tmp_path: Path, encryption_key: str) -> None:
    url = database_url(tmp_path)
    config = build_alembic_config(url)
    command.upgrade(config, "0002_nodes_subscriptions")
    insert_legacy_rows(url)
    original = read_all(url)

    with encryption_key_env(encryption_key):
        command.upgrade(config, "head")
        command.downgrade(config, "0002_nodes_subscriptions")

    restored = read_all(url)
    assert restored["subscriptions"][0]["url"] == SUB_URL
    assert json.loads(restored["nodes"][0]["params"]) == json.loads(original["nodes"][0]["params"])
    assert json.loads(restored["nodes"][1]["params"]) == json.loads(original["nodes"][1]["params"])
    assert restored["links"] == original["links"]

    engine = create_engine(url, future=True)
    try:
        with engine.connect() as connection:
            assert get_database_revision(connection) == "0002_nodes_subscriptions"
    finally:
        engine.dispose()