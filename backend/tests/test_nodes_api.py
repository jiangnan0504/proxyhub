"""节点管理接口测试。"""

from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient

from app.services.share_link_parser import parse_share_link

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
UUID_2 = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
SECRET_PASSWORD = "Sup3r-Secret-Pass"
VLESS_LINK = f"vless://{UUID}@node-a.example.com:443?security=tls&type=ws&path=%2Fws#A站节点"
TROJAN_LINK = f"trojan://{SECRET_PASSWORD}@node-b.example.com:8443?sni=b.example.com#B站节点"


def create_vless(client: TestClient, **overrides) -> dict:
    payload = {
        "name": "手动节点",
        "protocol": "vless",
        "server": "manual.example.com",
        "port": 443,
        "params": {"uuid": UUID_2, "security": "tls", "network": "ws", "ws_path": "/ws"},
        "remark": "测试",
        "enabled": True,
    }
    payload.update(overrides)
    response = client.post("/api/nodes", json=payload)
    assert response.status_code == 201, response.text
    return response.json()


# --------------------------------------------------------------------------- #
# CRUD
# --------------------------------------------------------------------------- #

def test_create_node_returns_normalized_manual_node(client: TestClient) -> None:
    body = create_vless(client)
    assert body["origin"] == "manual"
    assert body["manual_override"] is True
    assert body["server"] == "manual.example.com"
    assert body["params"]["uuid"] == UUID_2
    assert body["subscription_names"] == []
    assert "fingerprint" not in body


def test_create_node_rejects_missing_required_param(client: TestClient) -> None:
    response = client.post(
        "/api/nodes",
        json={"name": "缺少 UUID", "protocol": "vless", "server": "a.example.com", "port": 443, "params": {}},
    )
    assert response.status_code == 422
    assert "uuid" in response.json()["detail"]


def test_create_node_rejects_invalid_uuid_and_port(client: TestClient) -> None:
    response = client.post(
        "/api/nodes",
        json={
            "name": "bad",
            "protocol": "vless",
            "server": "a.example.com",
            "port": 443,
            "params": {"uuid": "not-a-uuid"},
        },
    )
    assert response.status_code == 422

    response = client.post(
        "/api/nodes",
        json={"name": "bad", "protocol": "trojan", "server": "a.example.com", "port": 99999, "params": {"password": "x"}},
    )
    assert response.status_code == 422


def test_create_node_rejects_unknown_params_and_protocol(client: TestClient) -> None:
    response = client.post(
        "/api/nodes",
        json={
            "name": "extra",
            "protocol": "trojan",
            "server": "a.example.com",
            "port": 443,
            "params": {"password": "x", "something_else": "y"},
        },
    )
    assert response.status_code == 422
    assert "something_else" in response.json()["detail"]

    response = client.post(
        "/api/nodes",
        json={"name": "x", "protocol": "wireguard", "server": "a.example.com", "port": 443, "params": {}},
    )
    assert response.status_code == 422


def test_create_duplicate_node_is_conflict(client: TestClient) -> None:
    create_vless(client)
    response = client.post(
        "/api/nodes",
        json={
            "name": "重复节点",
            "protocol": "vless",
            "server": "manual.example.com",
            "port": 443,
            "params": {"uuid": UUID_2, "security": "tls", "network": "ws", "ws_path": "/ws"},
        },
    )
    assert response.status_code == 409
    assert "已存在" in response.json()["detail"]


def test_update_node_and_toggle_enabled(client: TestClient) -> None:
    node = create_vless(client)

    response = client.patch(f"/api/nodes/{node['id']}", json={"name": "改名后的节点", "remark": ""})
    assert response.status_code == 200
    updated = response.json()
    assert updated["name"] == "改名后的节点"
    assert updated["remark"] is None
    assert updated["manual_override"] is True

    response = client.patch(f"/api/nodes/{node['id']}/enabled", json={"enabled": False})
    assert response.status_code == 200
    assert response.json()["enabled"] is False
    assert response.json()["enabled_override"] is True

    response = client.patch(f"/api/nodes/{node['id']}", json={"enabled": True})
    assert response.status_code == 200
    assert response.json()["enabled"] is True
    assert response.json()["enabled_override"] is True


def test_update_node_rejects_conflicting_fingerprint(client: TestClient) -> None:
    first = create_vless(client)
    second = create_vless(client, name="第二个", params={"uuid": UUID, "security": "tls"})

    response = client.patch(
        f"/api/nodes/{second['id']}",
        json={"server": first["server"], "port": first["port"], "params": first["params"]},
    )
    assert response.status_code == 409


def test_get_and_delete_node(client: TestClient) -> None:
    node = create_vless(client)
    assert client.get(f"/api/nodes/{node['id']}").status_code == 200
    assert client.get("/api/nodes/999999").status_code == 404

    assert client.delete(f"/api/nodes/{node['id']}").status_code == 204
    assert client.get(f"/api/nodes/{node['id']}").status_code == 404


# --------------------------------------------------------------------------- #
# 列表、筛选与分页
# --------------------------------------------------------------------------- #

def test_list_nodes_with_filters_and_pagination(client: TestClient) -> None:
    create_vless(client, name="节点 A", protocol="vless", params={"uuid": UUID, "security": "tls"})
    create_vless(client, name="节点 B", protocol="trojan", params={"password": "p1"}, server="t.example.com")
    create_vless(client, name="节点 C", protocol="shadowsocks", params={"cipher": "aes-128-gcm", "password": "p2"}, server="s.example.com")

    listing = client.get("/api/nodes", params={"page": 1, "page_size": 2}).json()
    assert listing["meta"]["total"] == 3
    assert listing["meta"]["total_pages"] == 2
    assert len(listing["items"]) == 2

    filtered = client.get("/api/nodes", params={"protocol": "trojan"}).json()
    assert filtered["meta"]["total"] == 1
    assert filtered["items"][0]["name"] == "节点 B"

    searched = client.get("/api/nodes", params={"q": "节点 C"}).json()
    assert searched["meta"]["total"] == 1

    manual = client.get("/api/nodes", params={"origin": "manual"}).json()
    assert manual["meta"]["total"] == 3
    assert client.get("/api/nodes", params={"origin": "subscription"}).json()["meta"]["total"] == 0

    disabled = client.get("/api/nodes", params={"enabled": False}).json()
    assert disabled["meta"]["total"] == 0

    assert client.get("/api/nodes", params={"protocol": "wireguard"}).status_code == 422
    assert client.get("/api/nodes", params={"page_size": 500}).status_code == 422


# --------------------------------------------------------------------------- #
# 批量导入
# --------------------------------------------------------------------------- #

def test_import_share_links_counts_success_duplicate_and_failure(client: TestClient) -> None:
    content = "\n".join(
        [
            "# 注释行",
            VLESS_LINK,
            TROJAN_LINK,
            VLESS_LINK,  # 同批次重复
            "vless://missing-uuid@bad.example.com:443#坏节点",
            "unknown://whatever",
        ]
    )
    response = client.post("/api/nodes/import", json={"content": content})
    assert response.status_code == 200

    body = response.json()
    assert body["added"] == 2
    assert body["duplicate"] == 1
    assert body["failed"] == 2
    assert body["total"] == 5
    assert body["errors"]
    assert all(UUID not in error for error in body["errors"])

    listing = client.get("/api/nodes").json()
    assert listing["meta"]["total"] == 2
    assert {item["origin"] for item in listing["items"]} == {"manual"}


def test_import_detects_duplicates_against_existing_nodes(client: TestClient) -> None:
    first = client.post("/api/nodes/import", json={"content": VLESS_LINK}).json()
    assert first["added"] == 1

    second = client.post("/api/nodes/import", json={"content": VLESS_LINK}).json()
    assert second["added"] == 0
    assert second["duplicate"] == 1
    assert client.get("/api/nodes").json()["meta"]["total"] == 1


def test_import_rejects_empty_content(client: TestClient) -> None:
    response = client.post("/api/nodes/import", json={"content": "   "})
    assert response.status_code == 422


# --------------------------------------------------------------------------- #
# 敏感信息
# --------------------------------------------------------------------------- #

def test_import_does_not_log_credentials(client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG):
        client.post("/api/nodes/import", json={"content": "\n".join([VLESS_LINK, TROJAN_LINK])})

    logged = "\n".join(record.getMessage() for record in caplog.records)
    assert UUID not in logged
    assert SECRET_PASSWORD not in logged
    assert "trojan://" not in logged


def test_node_endpoints_do_not_log_credentials(client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG):
        node = create_vless(client)
        client.patch(f"/api/nodes/{node['id']}", json={"name": "改名"})

    logged = "\n".join(record.getMessage() for record in caplog.records)
    assert UUID_2 not in logged


# --------------------------------------------------------------------------- #
# 分享链接
# --------------------------------------------------------------------------- #

SHARE_LINK_CASES = [
    (
        {
            "name": "VLESS 节点 / 01",
            "protocol": "vless",
            "server": "vl.example.com",
            "port": 443,
            "params": {
                "uuid": UUID,
                "encryption": "none",
                "security": "reality",
                "network": "grpc",
                "grpc_service": "grpc-svc",
                "grpc_mode": "gun",
                "sni": "vl.example.com",
                "fingerprint": "chrome",
                "alpn": "h2,http/1.1",
                "flow": "xtls-rprx-vision",
                "reality_public_key": "pub-key",
                "reality_short_id": "abcd",
                "support_x25519_mlkem768": True,
            },
        },
        ("uuid", "security", "network", "grpc_service", "grpc_mode", "sni", "fingerprint",
         "alpn", "flow", "reality_public_key", "reality_short_id", "support_x25519_mlkem768"),
    ),
    (
        {
            "name": "VMess 节点",
            "protocol": "vmess",
            "server": "vm.example.com",
            "port": 8443,
            "params": {
                "uuid": UUID,
                "alter_id": 64,
                "cipher": "auto",
                "network": "ws",
                "tls": "tls",
                "ws_host": "cdn.example.com",
                "ws_path": "/vm?ed=2048",
                "sni": "vm.example.com",
                "allow_insecure": True,
            },
        },
        ("uuid", "alter_id", "cipher", "network", "tls", "ws_host", "ws_path", "sni",
         "allow_insecure"),
    ),
    (
        {
            "name": "Trojan 节点",
            "protocol": "trojan",
            "server": "tr.example.com",
            "port": 443,
            "params": {
                "password": "P@ss:word/中文",
                "security": "tls",
                "network": "grpc",
                "grpc_service": "trojan-grpc",
                "sni": "tr.example.com",
                "alpn": "h2",
                "allow_insecure": True,
            },
        },
        ("password", "security", "network", "grpc_service", "sni", "alpn", "allow_insecure"),
    ),
    (
        {
            "name": "SS 节点",
            "protocol": "shadowsocks",
            "server": "ss.example.com",
            "port": 8388,
            "params": {
                "cipher": "aes-256-gcm",
                "password": "p@ss:word",
                "plugin": "obfs-local",
                "plugin_opts": "obfs=http;obfs-host=cdn.example.com",
            },
        },
        ("cipher", "password", "plugin", "plugin_opts"),
    ),
    (
        {
            "name": "AnyTLS 节点",
            "protocol": "anytls",
            "server": "at.example.com",
            "port": 443,
            "params": {
                "password": "P@ss:word",
                "sni": "at.example.com",
                "alpn": "h2,http/1.1",
                "fingerprint": "chrome",
                "allow_insecure": True,
            },
        },
        ("password", "sni", "alpn", "fingerprint", "allow_insecure"),
    ),
    (
        {
            "name": "Hysteria2 节点",
            "protocol": "hysteria2",
            "server": "hy.example.com",
            "port": 8443,
            "params": {
                "password": "P@ss:word",
                "sni": "hy.example.com",
                "alpn": "h3",
                "obfs": "salamander",
                "obfs_password": "obfs-secret",
                "pin_sha256": "AA:BB",
                "ports": "20000-30000",
                "up": "50",
                "down": "100",
                "allow_insecure": True,
            },
        },
        ("password", "sni", "alpn", "obfs", "obfs_password", "pin_sha256", "ports", "up",
         "down", "allow_insecure"),
    ),
    (
        {
            "name": "TUIC 节点",
            "protocol": "tuic",
            "server": "tuic.example.com",
            "port": 443,
            "params": {
                "uuid": UUID,
                "password": "P@ss:word",
                "sni": "tuic.example.com",
                "alpn": "h3",
                "congestion_control": "bbr",
                "udp_relay_mode": "native",
                "disable_sni": True,
                "reduce_rtt": True,
                "heartbeat_interval": 10000,
                "request_timeout": 8000,
                "allow_insecure": True,
            },
        },
        ("uuid", "password", "sni", "alpn", "congestion_control", "udp_relay_mode",
         "disable_sni", "reduce_rtt", "heartbeat_interval", "request_timeout",
         "allow_insecure"),
    ),
]


@pytest.mark.parametrize(("payload", "param_keys"), SHARE_LINK_CASES)
def test_share_link_round_trip(client: TestClient, payload: dict, param_keys: tuple[str, ...]) -> None:
    created = client.post("/api/nodes", json=payload)
    assert created.status_code == 201, created.text
    node = created.json()

    response = client.get(f"/api/nodes/{node['id']}/share-link")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["node_id"] == node["id"]
    assert body["protocol"] == payload["protocol"]
    assert body["link"] != f"{payload['server']}:{payload['port']}"

    parsed = parse_share_link(body["link"])
    assert parsed.protocol == payload["protocol"]
    assert parsed.name == payload["name"]
    assert parsed.server == payload["server"]
    assert parsed.port == payload["port"]
    for key in param_keys:
        assert parsed.params.get(key) == node["params"].get(key), key


def test_share_link_returns_404_for_unknown_node(client: TestClient) -> None:
    response = client.get("/api/nodes/999999/share-link")
    assert response.status_code == 404
