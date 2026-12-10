"""Mihomo 配置兼容性审查测试。"""

from __future__ import annotations

import yaml
from fastapi.testclient import TestClient

from app.schemas.config import GROUP_AUTO
from app.services.config_profile import default_profile

UUID_VLESS = "b831381d-6324-4d53-ad4f-8cda48b30811"
TROJAN_PASSWORD = "Trojan-Review-Test-9f8e"

VLESS_LINK = (
    f"vless://{UUID_VLESS}@vless.example.com:443"
    "?security=tls&type=ws&path=%2Fws&host=ws.example.com&sni=vless.example.com#VLESS节点"
)
TROJAN_LINK = (
    f"trojan://{TROJAN_PASSWORD}@trojan.example.com:8443"
    "?sni=trojan.example.com&type=ws&path=%2Ftr&host=tr.example.com#Trojan节点"
)


def generate_config(client: TestClient) -> dict:
    imported = client.post("/api/nodes/import", json={"content": f"{VLESS_LINK}\n{TROJAN_LINK}"})
    assert imported.status_code == 200, imported.text
    generated = client.post("/api/config/generate")
    assert generated.status_code == 200, generated.text
    return generated.json()


def test_review_requires_authentication(anonymous_client: TestClient) -> None:
    assert anonymous_client.post("/api/config/review").status_code == 401


def test_review_requires_existing_config(client: TestClient) -> None:
    response = client.post("/api/config/review")
    assert response.status_code == 404
    assert "尚未生成" in response.json()["detail"]


def test_valid_config_passes_for_both_clients(client: TestClient) -> None:
    generated = generate_config(client)
    response = client.post("/api/config/review")
    assert response.status_code == 200, response.text
    payload = response.json()

    assert payload["passed"] is True
    assert payload["message"] == "审查通过，可以正常使用。"
    assert payload["engine"] == "local-rules-v1"
    assert payload["compatibility"] == {"openclash": "pass", "clash_verge": "pass"}
    assert payload["node_count"] == 2
    assert payload["checksum"] == generated["checksum"]
    assert payload["checks"]
    assert all(item["status"] == "pass" for item in payload["checks"])
    assert payload["warnings"] == []

    # 审查结果只包含结构与状态，不回显节点凭据。
    assert UUID_VLESS not in response.text
    assert TROJAN_PASSWORD not in response.text


def test_tun_config_passes_with_openclash_warning(client: TestClient) -> None:
    imported = client.post("/api/nodes/import", json={"content": VLESS_LINK})
    assert imported.status_code == 200, imported.text

    profile = default_profile().model_dump(mode="python")
    profile["tun_enabled"] = True
    profile["tun_stack"] = "gvisor"
    saved = client.put("/api/config/profile", json=profile)
    assert saved.status_code == 200, saved.text
    assert client.post("/api/config/generate").status_code == 200

    payload = client.post("/api/config/review").json()
    assert payload["passed"] is True
    assert payload["message"] == "审查通过，可以正常使用。"
    assert payload["compatibility"] == {"openclash": "warning", "clash_verge": "pass"}
    assert any("TUN 已启用" in warning for warning in payload["warnings"])


def test_invalid_yaml_returns_failed_review(client: TestClient, settings) -> None:
    settings.resolved_config_dir.mkdir(parents=True, exist_ok=True)
    (settings.resolved_config_dir / "mihomo.yaml").write_text("proxies: [\n", encoding="utf-8")

    response = client.post("/api/config/review")
    assert response.status_code == 200, response.text
    payload = response.json()

    assert payload["passed"] is False
    assert payload["message"] != "审查通过，可以正常使用。"
    assert payload["compatibility"] == {"openclash": "fail", "clash_verge": "fail"}
    assert payload["checks"][0]["id"] == "yaml"


def test_group_name_colliding_with_proxy_is_rejected(client: TestClient, settings) -> None:
    config = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "proxies": [
            {
                "name": "冲突",
                "type": "ss",
                "server": "a.example.com",
                "port": 8388,
                "cipher": "aes-256-gcm",
                "password": "test-password",
                "udp": True,
            }
        ],
        "proxy-groups": [{"name": "冲突", "type": "select", "proxies": ["冲突"]}],
        "rules": ["MATCH,冲突"],
    }
    settings.resolved_config_dir.mkdir(parents=True, exist_ok=True)
    (settings.resolved_config_dir / "mihomo.yaml").write_text(
        yaml.safe_dump(config, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )

    payload = client.post("/api/config/review").json()
    assert payload["passed"] is False
    assert any("同名" in item["detail"] for item in payload["checks"] if item["status"] == "fail")


def test_allow_lan_is_a_warning_not_a_blocker(client: TestClient) -> None:
    imported = client.post("/api/nodes/import", json={"content": VLESS_LINK})
    assert imported.status_code == 200, imported.text

    profile = default_profile().model_dump(mode="python")
    profile["allow_lan"] = True
    assert client.put("/api/config/profile", json=profile).status_code == 200
    assert client.post("/api/config/generate").status_code == 200

    payload = client.post("/api/config/review").json()
    assert payload["passed"] is True
    assert payload["compatibility"] == {"openclash": "pass", "clash_verge": "pass"}
    assert any("allow-lan" in warning for warning in payload["warnings"])


def dns_split_profile() -> dict:
    profile = default_profile().model_dump(mode="python")
    profile.update(
        dns_split_enabled=True,
        dns_foreign_proxy_group=GROUP_AUTO,
        dns_cn_nameservers=["https://dns.alidns.com/dns-query"],
        dns_foreign_nameservers=["https://1.1.1.1/dns-query"],
        dns_default_nameservers=["223.5.5.5"],
        dns_proxy_server_nameservers=["119.29.29.29"],
    )
    return profile


def test_dns_split_review_passes(client: TestClient) -> None:
    imported = client.post("/api/nodes/import", json={"content": VLESS_LINK})
    assert imported.status_code == 200, imported.text
    assert client.put("/api/config/profile", json=dns_split_profile()).status_code == 200
    assert client.post("/api/config/generate").status_code == 200

    payload = client.post("/api/config/review").json()
    assert payload["passed"] is True
    dns_check = next(item for item in payload["checks"] if item["id"] == "dns")
    assert dns_check["status"] == "pass"
    assert "DNS 分流策略正常" in dns_check["detail"]


def test_dns_review_detects_unproxied_foreign_dns(
    client: TestClient, settings
) -> None:
    imported = client.post("/api/nodes/import", json={"content": VLESS_LINK})
    assert imported.status_code == 200, imported.text
    assert client.put("/api/config/profile", json=dns_split_profile()).status_code == 200
    assert client.post("/api/config/generate").status_code == 200

    path = settings.resolved_config_dir / "mihomo.yaml"
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    config["dns"]["nameserver"] = ["https://1.1.1.1/dns-query"]
    config["dns"]["nameserver-policy"]["geosite:geolocation-!cn"] = [
        "https://1.1.1.1/dns-query"
    ]
    path.write_text(
        yaml.safe_dump(config, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )

    payload = client.post("/api/config/review").json()
    assert payload["passed"] is False
    assert any(
        item["id"] == "dns" and item["status"] == "fail" and "缺少 #代理组" in item["detail"]
        for item in payload["checks"]
    )
