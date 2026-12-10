"""Mihomo 配置生成测试。

覆盖：四种协议的字段映射、无效节点处理、YAML 校验、预览/生成/下载/订阅输出、
旧配置保护，以及敏感字段不进入日志。
"""

from __future__ import annotations

import base64
import json
import logging

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.models.node import Node
from app.services import mihomo_generator
from app.services.config_profile import default_profile
from app.services.mihomo_generator import (
    GROUP_AUTO,
    GROUP_FALLBACK,
    GROUP_SELECT,
    NodeConfigError,
)

UUID_VLESS = "b831381d-6324-4d53-ad4f-8cda48b30811"
UUID_VMESS = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
TROJAN_PASSWORD = "Trojan-Pass-9f8e"
SS_PASSWORD = "ss-secret-7d6c"
SS_CIPHER = "aes-256-gcm"

VLESS_LINK = (
    f"vless://{UUID_VLESS}@vless.example.com:443"
    "?security=tls&type=ws&path=%2Fws&host=ws.example.com&sni=vless.example.com"
    "&fp=chrome&alpn=h2%2Chttp%2F1.1#VLESS节点"
)
TROJAN_LINK = (
    f"trojan://{TROJAN_PASSWORD}@trojan.example.com:8443"
    "?sni=trojan.example.com&type=ws&path=%2Ftr&host=tr.example.com#Trojan节点"
)
VMESS_LINK = "vmess://" + base64.b64encode(
    json.dumps(
        {
            "v": "2",
            "ps": "VMess节点",
            "add": "vmess.example.com",
            "port": "443",
            "id": UUID_VMESS,
            "aid": "0",
            "scy": "auto",
            "net": "ws",
            "type": "none",
            "host": "ws.example.com",
            "path": "/vm",
            "tls": "tls",
            "sni": "vmess.example.com",
        }
    ).encode("utf-8")
).decode("ascii")

VMESS_LINK_WITH_DEFAULTS = "vmess://" + base64.b64encode(
    json.dumps(
        {
            "v": "2",
            "ps": "VMess默认值节点",
            "add": "vmess-default.example.com",
            "port": "443",
            "id": UUID_VMESS,
            "net": "ws",
            "host": "ws.example.com",
            "path": "/vm",
            "tls": "tls",
        }
    ).encode("utf-8")
).decode("ascii")
SS_LINK = "ss://" + base64.b64encode(
    f"{SS_CIPHER}:{SS_PASSWORD}@ss.example.com:8388".encode("utf-8")
).decode("ascii")
SS_PLUGIN_LINK = (
    "ss://"
    + base64.b64encode(f"aes-128-gcm:pw@ss2.example.com:8388".encode("utf-8")).decode("ascii")
    + "?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dexample.com#SS插件节点"
)
KCP_LINK = f"vless://{UUID_VLESS}@kcp.example.com:443?security=tls&type=kcp#KCP节点"
REALITY_MLKEM_LINK = (
    f"vless://{UUID_VLESS}@reality.example.com:443?encryption=none&security=reality"
    "&sni=www.apple.com&fp=chrome&pbk=public-key&sid=abcd1234"
    "&flow=xtls-rprx-vision&support-x25519mlkem768=true#Reality节点"
)
ANYTLS_LINK = (
    "anytls://AnyTLS-Secret-1@anytls.example.com:443"
    "?sni=anytls.example.com&fp=chrome&alpn=h2%2Chttp%2F1.1&insecure=1#AnyTLS节点"
)
HYSTERIA2_LINK = (
    "hysteria2://HY2-Secret-1@hy2.example.com:8443"
    "?sni=hy2.example.com&insecure=1&obfs=salamander&obfs-password=obfs-secret"
    "&alpn=h3&mport=20000-30000&pinSHA256=" + "a" * 64 + "#Hysteria2节点"
)
TUIC_LINK = (
    f"tuic://{UUID_VMESS}:TUIC-Secret-1@tuic.example.com:13157"
    "?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=tuic.example.com"
    "&insecure=1&disable_sni=0&reduce_rtt=1&heartbeat=10s&request_timeout=8000"
    "&token=tk-1#TUIC节点"
)


def import_links(client: TestClient, content: str) -> dict:
    response = client.post("/api/nodes/import", json={"content": content})
    assert response.status_code == 200, response.text
    return response.json()


def generate(client: TestClient) -> dict:
    response = client.post("/api/config/generate")
    assert response.status_code == 200, response.text
    return response.json()


def proxies_by_name(payload: dict) -> dict:
    config = yaml.safe_load(payload["yaml_text"])
    return {proxy["name"]: proxy for proxy in config["proxies"]}


# --------------------------------------------------------------------------- #
# 协议字段映射
# --------------------------------------------------------------------------- #

def test_vless_ws_tls_fields(client: TestClient) -> None:
    import_links(client, VLESS_LINK)
    payload = generate(client)
    proxy = proxies_by_name(payload)["VLESS节点"]

    assert proxy["type"] == "vless"
    assert proxy["server"] == "vless.example.com"
    assert proxy["port"] == 443
    assert proxy["uuid"] == UUID_VLESS
    assert proxy["tls"] is True
    assert proxy["servername"] == "vless.example.com"
    assert proxy["network"] == "ws"
    assert proxy["ws-opts"] == {"path": "/ws", "headers": {"Host": "ws.example.com"}}
    assert proxy["client-fingerprint"] == "chrome"
    assert proxy["alpn"] == ["h2", "http/1.1"]
    # 解析器没有给出 flow / reality 参数，就不能凭空生成
    assert "flow" not in proxy
    assert "reality-opts" not in proxy


def test_vless_reality_mlkem_hint_reaches_mihomo_config(client: TestClient) -> None:
    import_links(client, REALITY_MLKEM_LINK)
    proxy = proxies_by_name(generate(client))["Reality节点"]

    assert proxy["tls"] is True
    assert proxy["flow"] == "xtls-rprx-vision"
    assert proxy["servername"] == "www.apple.com"
    assert proxy["reality-opts"] == {
        "public-key": "public-key",
        "short-id": "abcd1234",
        "support-x25519mlkem768": True,
    }


def test_trojan_ws_fields(client: TestClient) -> None:
    import_links(client, TROJAN_LINK)
    proxy = proxies_by_name(generate(client))["Trojan节点"]

    assert proxy["type"] == "trojan"
    assert proxy["password"] == TROJAN_PASSWORD
    assert proxy["sni"] == "trojan.example.com"
    assert proxy["network"] == "ws"
    assert proxy["ws-opts"]["path"] == "/tr"
    assert "tls" not in proxy  # trojan 本身即 TLS，不额外写 tls 字段


def test_vmess_fields(client: TestClient) -> None:
    import_links(client, VMESS_LINK)
    proxy = proxies_by_name(generate(client))["VMess节点"]

    assert proxy["type"] == "vmess"
    assert proxy["uuid"] == UUID_VMESS
    assert proxy["cipher"] == "auto"
    assert proxy["alterId"] == 0
    assert proxy["tls"] is True
    assert proxy["servername"] == "vmess.example.com"
    assert proxy["network"] == "ws"
    assert proxy["ws-opts"]["path"] == "/vm"


def test_vmess_writes_required_defaults_when_share_link_omits_them(client: TestClient) -> None:
    """Mihomo 强制要求 VMess 提供 alterId 与 cipher，即使分享链接省略也要补默认值。"""
    import_links(client, VMESS_LINK_WITH_DEFAULTS)
    proxy = proxies_by_name(generate(client))["VMess默认值节点"]

    assert proxy["alterId"] == 0
    assert proxy["cipher"] == "auto"


def test_shadowsocks_fields(client: TestClient) -> None:
    import_links(client, SS_LINK)
    proxy = proxies_by_name(generate(client))["ss.example.com:8388"]

    assert proxy["type"] == "ss"
    assert proxy["cipher"] == SS_CIPHER
    assert proxy["password"] == SS_PASSWORD
    assert "plugin" not in proxy  # 没有插件就不能凭空写


def test_shadowsocks_plugin_options(client: TestClient) -> None:
    import_links(client, SS_PLUGIN_LINK)
    proxy = proxies_by_name(generate(client))["SS插件节点"]

    assert proxy["plugin"] == "obfs"
    assert proxy["plugin-opts"] == {"mode": "tls", "host": "example.com"}


def test_anytls_fields(client: TestClient) -> None:
    import_links(client, ANYTLS_LINK)
    proxy = proxies_by_name(generate(client))["AnyTLS节点"]

    assert proxy["type"] == "anytls"
    assert proxy["password"] == "AnyTLS-Secret-1"
    assert proxy["sni"] == "anytls.example.com"
    assert proxy["client-fingerprint"] == "chrome"
    assert proxy["alpn"] == ["h2", "http/1.1"]
    assert proxy["skip-cert-verify"] is True
    assert proxy["udp"] is True


def test_hysteria2_fields(client: TestClient) -> None:
    import_links(client, HYSTERIA2_LINK)
    proxy = proxies_by_name(generate(client))["Hysteria2节点"]

    assert proxy["type"] == "hysteria2"
    assert proxy["password"] == "HY2-Secret-1"
    assert proxy["sni"] == "hy2.example.com"
    assert proxy["alpn"] == ["h3"]
    assert proxy["obfs"] == "salamander"
    assert proxy["obfs-password"] == "obfs-secret"
    assert proxy["ports"] == "20000-30000"
    assert proxy["fingerprint"] == "a" * 64
    assert proxy["skip-cert-verify"] is True
    assert "network" not in proxy


def test_tuic_fields(client: TestClient) -> None:
    import_links(client, TUIC_LINK)
    proxy = proxies_by_name(generate(client))["TUIC节点"]

    assert proxy["type"] == "tuic"
    assert proxy["uuid"] == UUID_VMESS
    assert proxy["password"] == "TUIC-Secret-1"
    assert proxy["sni"] == "tuic.example.com"
    assert proxy["alpn"] == ["h3"]
    assert proxy["congestion-controller"] == "bbr"
    assert proxy["udp-relay-mode"] == "native"
    assert proxy["disable-sni"] is False
    assert proxy["reduce-rtt"] is True
    assert proxy["heartbeat-interval"] == 10000
    assert proxy["request-timeout"] == 8000
    assert proxy["skip-cert-verify"] is True
    assert proxy["token"] == "tk-1"


def test_all_supported_protocols_in_one_config(client: TestClient) -> None:
    import_links(
        client,
        "\n".join([VLESS_LINK, TROJAN_LINK, VMESS_LINK, SS_LINK, ANYTLS_LINK, HYSTERIA2_LINK, TUIC_LINK]),
    )
    payload = generate(client)

    assert payload["node_count"] == 7
    types = {proxy["type"] for proxy in proxies_by_name(payload).values()}
    assert types == {"vless", "trojan", "vmess", "ss", "anytls", "hysteria2", "tuic"}

    config = yaml.safe_load(payload["yaml_text"])
    assert config["mode"] == "rule"
    assert config["allow-lan"] is False
    assert config["proxy-groups"][0]["name"] == GROUP_SELECT
    assert config["rules"][-1] == f"MATCH,{GROUP_FALLBACK}"


# --------------------------------------------------------------------------- #
# 无效节点处理
# --------------------------------------------------------------------------- #

def test_unsupported_transport_is_skipped_with_reason(client: TestClient) -> None:
    import_links(client, "\n".join([VLESS_LINK, KCP_LINK]))
    payload = generate(client)

    assert payload["node_count"] == 1
    assert any("KCP节点" in warning for warning in payload["warnings"])
    assert "KCP节点" not in proxies_by_name(payload)


def test_disabled_nodes_are_ignored(client: TestClient) -> None:
    import_links(client, "\n".join([VLESS_LINK, TROJAN_LINK]))
    listing = client.get("/api/nodes").json()
    target = next(item for item in listing["items"] if item["name"] == "Trojan节点")
    assert client.patch(f"/api/nodes/{target['id']}/enabled", json={"enabled": False}).status_code == 200

    payload = generate(client)
    assert payload["node_count"] == 1
    assert any("未启用" in warning for warning in payload["warnings"])


def test_missing_required_param_is_skipped(client: TestClient, session) -> None:
    """直接构造一条参数不完整的节点（API 层会拒绝，这里测试生成器的防御）。"""
    import_links(client, VLESS_LINK)
    session.add(
        Node(
            name="坏节点",
            protocol="vless",
            server="broken.example.com",
            port=443,
            params={"encryption": "none"},
            enabled=True,
            origin="manual",
            manual_override=True,
            fingerprint="f" * 64,
        )
    )
    session.commit()

    payload = generate(client)
    assert payload["node_count"] == 1
    assert any("坏节点" in warning for warning in payload["warnings"])


def test_generate_without_usable_nodes_fails(client: TestClient) -> None:
    import_links(client, KCP_LINK)
    response = client.post("/api/config/generate")
    assert response.status_code == 422
    assert response.json()["code"] == "config_invalid"


def test_duplicate_node_names_are_made_unique(client: TestClient, session) -> None:
    import_links(client, VLESS_LINK)
    session.add(
        Node(
            name="VLESS节点",
            protocol="trojan",
            server="dup.example.com",
            port=8443,
            params={"password": "dup-pass"},
            enabled=True,
            origin="manual",
            manual_override=True,
            fingerprint="d" * 64,
        )
    )
    session.commit()

    names = generate(client)["proxy_names"]
    assert len(names) == len(set(names)) == 2
    assert names[0] == "VLESS节点"
    assert names[1].startswith("VLESS节点 #")


# --------------------------------------------------------------------------- #
# 校验
# --------------------------------------------------------------------------- #

def test_validate_config_detects_problems() -> None:
    base = mihomo_generator._assemble(
        [(None, {"name": "n1", "type": "vless", "server": "a.example.com", "port": 443, "uuid": UUID_VLESS})],
        default_profile(),
        {},
    )
    assert mihomo_generator.validate_config(base) == []

    no_match = {**base, "rules": ["GEOIP,CN,DIRECT"]}
    assert any("MATCH" in error for error in mihomo_generator.validate_config(no_match))

    bad_port = {**base, "proxies": [{**base["proxies"][0], "port": 0}]}
    assert any("端口" in error for error in mihomo_generator.validate_config(bad_port))

    missing_uuid = {**base, "proxies": [{"name": "n1", "type": "vless", "server": "a", "port": 443}]}
    assert any("uuid" in error for error in mihomo_generator.validate_config(missing_uuid))

    bad_group = {
        **base,
        "proxy-groups": [{"name": "组", "type": "select", "proxies": ["不存在的节点"]}],
    }
    assert any("不存在的成员" in error for error in mihomo_generator.validate_config(bad_group))

    empty_proxies = {**base, "proxies": []}
    assert mihomo_generator.validate_config(empty_proxies)


def test_yaml_round_trip_is_lossless(client: TestClient) -> None:
    import_links(client, "\n".join([VLESS_LINK, TROJAN_LINK, VMESS_LINK, SS_LINK]))
    payload = generate(client)
    config = yaml.safe_load(payload["yaml_text"])
    assert mihomo_generator.render_yaml(config) == payload["yaml_text"]


def test_build_proxy_rejects_unknown_protocol() -> None:
    node = Node(
        name="x",
        protocol="tuic",
        server="a.example.com",
        port=443,
        params={},
        enabled=True,
        origin="manual",
        manual_override=True,
        fingerprint="x" * 64,
    )
    with pytest.raises(NodeConfigError):
        mihomo_generator.build_proxy(node)


# --------------------------------------------------------------------------- #
# 预览 / 生成 / 下载 / 旧配置保护
# --------------------------------------------------------------------------- #

def test_preview_does_not_write_file(client: TestClient) -> None:
    import_links(client, VLESS_LINK)

    preview = client.post("/api/config/preview")
    assert preview.status_code == 200
    assert preview.json()["node_count"] == 1

    current = client.get("/api/config/current").json()
    assert current["exists"] is False
    assert current["yaml_text"] is None


def test_generate_then_read_and_download(client: TestClient) -> None:
    import_links(client, "\n".join([VLESS_LINK, TROJAN_LINK]))
    generated = generate(client)
    assert generated["node_count"] == 2

    current = client.get("/api/config/current").json()
    assert current["exists"] is True
    assert current["checksum"] == generated["checksum"]
    assert current["yaml_text"] == generated["yaml_text"]

    download = client.get("/api/config/download")
    assert download.status_code == 200
    assert "attachment" in download.headers["content-disposition"]
    assert download.text == generated["yaml_text"]


def test_failed_generation_keeps_previous_config(client: TestClient, session) -> None:
    import_links(client, VLESS_LINK)
    first = generate(client)

    # 删除全部节点后再生成：必须失败，且磁盘上仍是上一份可用配置
    for node in session.scalars(select(Node)):
        session.delete(node)
    session.commit()

    failed = client.post("/api/config/generate")
    assert failed.status_code == 422

    current = client.get("/api/config/current").json()
    assert current["exists"] is True
    assert current["checksum"] == first["checksum"]
    assert current["yaml_text"] == first["yaml_text"]


def test_validate_endpoint_reports_invalid_saved_config(client: TestClient) -> None:
    import_links(client, VLESS_LINK)
    generate(client)
    assert client.post("/api/config/validate").json()["valid"] is True

    from app.core.config import get_settings

    path = get_settings().resolved_config_dir / "mihomo.yaml"
    path.write_text("proxies: []\n", encoding="utf-8")

    result = client.post("/api/config/validate").json()
    assert result["valid"] is False
    assert result["errors"]


def test_validate_endpoint_requires_existing_config(client: TestClient) -> None:
    response = client.post("/api/config/validate")
    assert response.status_code == 404


# --------------------------------------------------------------------------- #
# 订阅输出令牌
# --------------------------------------------------------------------------- #

def test_subscription_output_uses_independent_token(
    client: TestClient, anonymous_client: TestClient
) -> None:
    import_links(client, VLESS_LINK)
    generated = generate(client)

    token_body = client.get("/api/config/output-token").json()
    token = token_body["token"]
    assert len(token) >= 32
    assert token_body["subscription_path"] == f"/api/config/sub/{token}"

    # 无需认证即可拉取
    response = anonymous_client.get(f"/api/config/sub/{token}")
    assert response.status_code == 200
    assert response.text == generated["yaml_text"]

    # 错误令牌统一 404
    assert anonymous_client.get("/api/config/sub/whatever").status_code == 404


def test_rotating_output_token_invalidates_old_link(
    client: TestClient, anonymous_client: TestClient
) -> None:
    import_links(client, VLESS_LINK)
    generate(client)

    old_token = client.get("/api/config/output-token").json()["token"]
    assert anonymous_client.get(f"/api/config/sub/{old_token}").status_code == 200

    new_token = client.post("/api/config/output-token/rotate").json()["token"]
    assert new_token != old_token
    assert anonymous_client.get(f"/api/config/sub/{old_token}").status_code == 404
    assert anonymous_client.get(f"/api/config/sub/{new_token}").status_code == 200


# --------------------------------------------------------------------------- #
# 日志脱敏
# --------------------------------------------------------------------------- #

def test_generation_logs_do_not_leak_credentials(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    import_links(client, "\n".join([VLESS_LINK, TROJAN_LINK, VMESS_LINK, SS_LINK]))

    with caplog.at_level(logging.DEBUG):
        generate(client)

    assert UUID_VLESS not in caplog.text
    assert UUID_VMESS not in caplog.text
    assert TROJAN_PASSWORD not in caplog.text
    assert SS_PASSWORD not in caplog.text


def test_dns_split_generation_uses_proxy_for_foreign_queries(client: TestClient) -> None:
    import_links(client, VLESS_LINK)
    draft = default_profile().model_dump(mode="python")
    draft.update(
        dns_split_enabled=True,
        dns_cn_nameservers=[
            "https://dns.alidns.com/dns-query",
            "https://doh.pub/dns-query",
        ],
        dns_foreign_nameservers=[
            "https://1.1.1.1/dns-query#DIRECT",
            "https://8.8.8.8/dns-query",
        ],
        dns_foreign_proxy_group=GROUP_AUTO,
        dns_default_nameservers=["223.5.5.5", "119.29.29.29"],
        dns_proxy_server_nameservers=["223.5.5.5", "119.29.29.29"],
    )
    saved = client.put("/api/config/profile", json=draft)
    assert saved.status_code == 200, saved.text

    config = yaml.safe_load(generate(client)["yaml_text"])
    dns = config["dns"]
    foreign = [
        f"https://1.1.1.1/dns-query#{GROUP_AUTO}",
        f"https://8.8.8.8/dns-query#{GROUP_AUTO}",
    ]

    assert dns["default-nameserver"] == ["223.5.5.5", "119.29.29.29"]
    assert dns["proxy-server-nameserver"] == ["223.5.5.5", "119.29.29.29"]
    assert dns["nameserver"] == foreign
    assert dns["nameserver-policy"] == {
        "geosite:cn,private": [
            "https://dns.alidns.com/dns-query",
            "https://doh.pub/dns-query",
        ],
        "geosite:geolocation-!cn": foreign,
    }
    assert "fallback" not in dns
    assert mihomo_generator.validate_config(config) == []


def test_enhanced_mode_is_written_to_dns_config(client: TestClient) -> None:
    import_links(client, VLESS_LINK)
    draft = default_profile().model_dump(mode="python")
    assert draft["enhanced_mode"] == "fake-ip"

    fake_ip = yaml.safe_load(generate(client)["yaml_text"])
    assert fake_ip["dns"]["enhanced-mode"] == "fake-ip"
    assert fake_ip["dns"]["fake-ip-range"] == "198.18.0.1/16"

    draft["enhanced_mode"] = "redir-host"
    saved = client.put("/api/config/profile", json=draft)
    assert saved.status_code == 200, saved.text

    redir_host = yaml.safe_load(generate(client)["yaml_text"])
    assert redir_host["dns"]["enhanced-mode"] == "redir-host"
    assert "fake-ip-range" not in redir_host["dns"]
    assert mihomo_generator.validate_config(redir_host) == []
