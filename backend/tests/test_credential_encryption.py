"""敏感数据静态加密测试（第四阶段）。

覆盖四类要求：
1. **明文不落盘**：订阅地址与节点凭据在数据库里确实是密文，连数据库文件本身也搜不到明文。
2. **可还原**：使用正确密钥时，ORM、显式查看接口与 Mihomo 配置生成都能拿回原始值。
3. **安全失败**：密钥错误、密文损坏、密钥缺失时一律拒绝，不会把密文当明文使用。
4. **不泄露**：API 响应与日志中既没有明文敏感值，也没有密文。
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.engine import Engine

from app.core.crypto import (
    ENCRYPTED_PREFIX,
    CredentialCipher,
    generate_encryption_key,
)

UUID_VLESS = "b831381d-6324-4d53-ad4f-8cda48b30811"
UUID_VMESS = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
TROJAN_PASSWORD = "Sup3r-Secret-Trojan-Pass"
SS_PASSWORD = "Ss-Secret-Pass-9x"
SUB_TOKEN = "9f8e7d6c5b4a1f2e3d4c5b6a"
SUB_URL = f"https://sub.example.com/api/v1/client/subscribe?token={SUB_TOKEN}"
LEGACY_URL = "https://legacy.example.com/sub/legacy-path"

TROJAN_LINK = f"trojan://{TROJAN_PASSWORD}@node-b.example.com:8443?sni=b.example.com#节点B"


@contextlib.contextmanager
def without_encryption_key() -> Iterator[None]:
    """临时移除加密密钥，验证 fail closed 行为，退出后完整恢复。"""
    from app.core.config import reset_settings_cache
    from app.core.crypto import reset_cipher_cache

    previous = os.environ.get("PROXYHUB_ENCRYPTION_KEY")
    os.environ["PROXYHUB_ENCRYPTION_KEY"] = ""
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


def raw_rows(engine: Engine, sql: str, **params: object) -> list[dict]:
    """绕过 ORM 直接读库，确认"磁盘上到底存了什么"。"""
    with engine.connect() as connection:
        return [dict(row._mapping) for row in connection.execute(text(sql), params)]


def create_subscription(client: TestClient, name: str = "主机场", url: str = SUB_URL) -> dict:
    response = client.post("/api/subscriptions", json={"name": name, "url": url, "enabled": True})
    assert response.status_code == 201, response.text
    return response.json()


def create_vless_node(client: TestClient) -> dict:
    response = client.post(
        "/api/nodes",
        json={
            "name": "手动节点",
            "protocol": "vless",
            "server": "manual.example.com",
            "port": 443,
            "params": {"uuid": UUID_VLESS, "security": "tls", "network": "ws", "ws_path": "/ws"},
            "enabled": True,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


# --------------------------------------------------------------------------- #
# 明文不落盘
# --------------------------------------------------------------------------- #

def test_subscription_url_is_encrypted_at_rest(client: TestClient, engine: Engine) -> None:
    create_subscription(client)

    rows = raw_rows(engine, "SELECT url FROM subscriptions")
    assert len(rows) == 1
    stored = rows[0]["url"]
    assert stored.startswith(ENCRYPTED_PREFIX)
    # 令牌与主机名都不能以明文出现
    assert SUB_TOKEN not in stored
    assert "sub.example.com" not in stored


def test_node_credentials_are_encrypted_at_rest(client: TestClient, engine: Engine) -> None:
    create_vless_node(client)
    imported = client.post("/api/nodes/import", json={"content": TROJAN_LINK})
    assert imported.status_code == 200, imported.text

    rows = raw_rows(engine, "SELECT protocol, params FROM nodes ORDER BY id")
    assert len(rows) == 2

    vless_raw = next(row["params"] for row in rows if row["protocol"] == "vless")
    trojan_raw = next(row["params"] for row in rows if row["protocol"] == "trojan")

    assert UUID_VLESS not in vless_raw
    assert TROJAN_PASSWORD not in trojan_raw

    # 明文 JSON 对象变成了"密文字符串标量"
    for raw in (vless_raw, trojan_raw):
        stored = json.loads(raw)
        assert isinstance(stored, str)
        assert stored.startswith(ENCRYPTED_PREFIX)


def test_database_file_contains_no_plaintext_secrets(client: TestClient, engine: Engine) -> None:
    """连数据库文件（含 WAL）都搜不到明文凭据，才算真正做到了静态加密。"""
    create_subscription(client)
    create_vless_node(client)
    assert client.post("/api/nodes/import", json={"content": TROJAN_LINK}).status_code == 200

    base = Path(str(engine.url.database))
    blob = b""
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{base}{suffix}")
        if candidate.exists():
            blob += candidate.read_bytes()

    assert SUB_TOKEN.encode() not in blob
    assert TROJAN_PASSWORD.encode() not in blob
    assert UUID_VLESS.encode() not in blob
    assert ENCRYPTED_PREFIX.encode() in blob  # 反过来确认密文确实写进去了


# --------------------------------------------------------------------------- #
# 正确密钥可以完整还原
# --------------------------------------------------------------------------- #

def test_values_roundtrip_through_orm(client: TestClient, session_factory) -> None:
    from app.models.node import Node
    from app.models.subscription import Subscription

    create_subscription(client)
    create_vless_node(client)

    session = session_factory()
    try:
        subscription = session.query(Subscription).one()
        assert subscription.url == SUB_URL
        node = session.query(Node).one()
        assert node.params["uuid"] == UUID_VLESS
        assert node.params["ws_path"] == "/ws"
    finally:
        session.close()


def test_explicit_url_endpoint_returns_decrypted_url(client: TestClient) -> None:
    created = create_subscription(client)
    response = client.get(f"/api/subscriptions/{created['id']}/url")
    assert response.status_code == 200
    assert response.json()["url"] == SUB_URL


def test_refresh_receives_decrypted_url(client: TestClient, fetcher_stub) -> None:
    """抓取器必须拿到明文地址，而不是密文——这是加密不能破坏的核心链路。"""
    created = create_subscription(client)
    fetcher_stub.queue_content(TROJAN_LINK)

    response = client.post(f"/api/subscriptions/{created['id']}/refresh")
    assert response.status_code == 200, response.text
    assert fetcher_stub.calls == [SUB_URL]

    nodes = client.get("/api/nodes").json()
    assert nodes["meta"]["total"] == 1
    assert nodes["items"][0]["params"]["password"] == TROJAN_PASSWORD


def test_config_generation_uses_decrypted_credentials(client: TestClient) -> None:
    create_vless_node(client)
    assert client.post("/api/nodes/import", json={"content": TROJAN_LINK}).status_code == 200

    response = client.post("/api/config/preview")
    assert response.status_code == 200, response.text
    yaml_text = response.json()["yaml_text"]
    assert UUID_VLESS in yaml_text
    assert TROJAN_PASSWORD in yaml_text


# --------------------------------------------------------------------------- #
# 安全失败
# --------------------------------------------------------------------------- #

def test_wrong_key_fails_safely(client: TestClient, engine: Engine) -> None:
    """用另一把（合法但不同的）密钥写进去的数据必须解不开，且不能回退成明文。"""
    create_subscription(client)
    foreign = CredentialCipher.from_key(generate_encryption_key())
    foreign_value = foreign.encrypt_text("https://other.example.com/secret-path")

    with engine.begin() as connection:
        connection.execute(text("UPDATE subscriptions SET url = :url"), {"url": foreign_value})

    response = client.get("/api/subscriptions")
    assert response.status_code == 503
    assert response.json()["code"] == "credential_cipher_unavailable"
    assert "secret-path" not in response.text
    assert ENCRYPTED_PREFIX not in response.text


def test_corrupted_ciphertext_fails_safely(client: TestClient, engine: Engine) -> None:
    create_subscription(client)
    tampered = f"{ENCRYPTED_PREFIX}AAAA-tampered-ciphertext"

    with engine.begin() as connection:
        connection.execute(text("UPDATE subscriptions SET url = :url"), {"url": tampered})

    response = client.get("/api/subscriptions")
    assert response.status_code == 503
    assert "AAAA-tampered-ciphertext" not in response.text


def test_missing_key_refuses_to_write_plaintext(client: TestClient, engine: Engine) -> None:
    with without_encryption_key():
        response = client.post(
            "/api/subscriptions", json={"name": "主机场", "url": SUB_URL, "enabled": True}
        )
        assert response.status_code == 503
        assert response.json()["code"] == "credential_cipher_unavailable"
        # 关键：失败之后数据库里不能留下明文
        count = raw_rows(engine, "SELECT COUNT(*) AS total FROM subscriptions")[0]["total"]
        assert count == 0

    # 恢复密钥后一切照常
    created = create_subscription(client)
    assert created["id"] >= 1


def test_missing_key_refuses_to_read_encrypted_data(client: TestClient) -> None:
    created = create_subscription(client)
    with without_encryption_key():
        response = client.get(f"/api/subscriptions/{created['id']}")
        assert response.status_code == 503
        assert response.json()["code"] == "credential_cipher_unavailable"


def test_legacy_plaintext_row_is_readable(client: TestClient, engine: Engine) -> None:
    """升级前遗留的明文行在迁移执行前仍可读取（0003 迁移会把它们加密）。"""
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO subscriptions (name, url, enabled, last_refresh_status, node_count,"
                " last_added, last_updated, last_removed, last_duplicate, last_failed,"
                " created_at, updated_at)"
                " VALUES (:name, :url, 1, 'never', 0, 0, 0, 0, 0, 0, :now, :now)"
            ),
            {"name": "旧订阅", "url": LEGACY_URL, "now": "2026-10-16 00:00:00.000000"},
        )

    body = client.get("/api/subscriptions").json()
    assert body["items"][0]["url_masked"].startswith("https://legacy.example.com/")
    assert client.get(f"/api/subscriptions/{body['items'][0]['id']}/url").json()["url"] == LEGACY_URL


# --------------------------------------------------------------------------- #
# 健康检查与不泄露
# --------------------------------------------------------------------------- #

def test_health_reports_encryption_ready(client: TestClient) -> None:
    body = client.get("/api/health").json()
    assert body["status"] == "ok"
    assert body["encryption"]["configured"] is True
    assert body["encryption"]["detail"] is None


def test_health_is_degraded_without_encryption_key(client: TestClient) -> None:
    with without_encryption_key():
        body = client.get("/api/health").json()
        assert body["status"] == "degraded"
        assert body["encryption"]["configured"] is False
        assert "PROXYHUB_ENCRYPTION_KEY" in body["encryption"]["detail"]

    assert client.get("/api/health").json()["status"] == "ok"


def test_health_never_exposes_key_material(client: TestClient, encryption_key: str) -> None:
    response = client.get("/api/health")
    assert encryption_key not in response.text
    assert "fingerprint" not in response.text


def test_api_responses_do_not_leak_ciphertext(client: TestClient) -> None:
    create_subscription(client)
    create_vless_node(client)

    for path in ("/api/subscriptions", "/api/nodes"):
        response = client.get(path)
        assert response.status_code == 200
        assert ENCRYPTED_PREFIX not in response.text


def test_logs_never_contain_secrets_or_ciphertext(
    client: TestClient, fetcher_stub, caplog: pytest.LogCaptureFixture
) -> None:
    created = create_subscription(client)
    fetcher_stub.queue_content(TROJAN_LINK)

    with caplog.at_level(logging.DEBUG):
        assert client.post(f"/api/subscriptions/{created['id']}/refresh").status_code == 200
        assert client.get("/api/nodes").status_code == 200

    logged = caplog.text
    assert SUB_TOKEN not in logged
    assert SUB_URL not in logged
    assert TROJAN_PASSWORD not in logged
    assert ENCRYPTED_PREFIX not in logged