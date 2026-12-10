"""Mihomo 生成策略（配置模板、代理组、规则与节点筛选）测试。"""

from __future__ import annotations

import copy
import json

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.models.app_meta import AppMeta
from app.models.node import Node
from app.models.node_subscription import NodeSubscription
from app.models.subscription import Subscription
from app.schemas.config import (
    DEFAULT_MIXED_PORT,
    GROUP_AUTO,
    GROUP_FALLBACK,
    GROUP_SELECT,
)
from app.services.config_profile import PROFILE_KEY, default_profile

UUID_VLESS = "b831381d-6324-4d53-ad4f-8cda48b30811"
TROJAN_PASSWORD = "Trojan-Profile-Test-9f8e"

VLESS_LINK = (
    f"vless://{UUID_VLESS}@vless.example.com:443"
    "?security=tls&type=ws&path=%2Fws&host=ws.example.com&sni=vless.example.com#VLESS节点"
)
TROJAN_LINK = (
    f"trojan://{TROJAN_PASSWORD}@trojan.example.com:8443"
    "?sni=trojan.example.com&type=ws&path=%2Ftr&host=tr.example.com#Trojan节点"
)


def import_links(client: TestClient, content: str) -> None:
    response = client.post("/api/nodes/import", json={"content": content})
    assert response.status_code == 200, response.text


def custom_profile(**overrides) -> dict:
    payload = default_profile().model_dump(mode="python")
    payload.update(overrides)
    return payload


def add_subscription_source(session, node_name: str, subscription_name: str) -> None:
    node = session.scalar(select(Node).where(Node.name == node_name))
    assert node is not None
    subscription = Subscription(name=subscription_name, url="https://sub.example.com/test-token")
    session.add(subscription)
    session.flush()
    session.add(NodeSubscription(node_id=node.id, subscription_id=subscription.id))
    session.commit()


def groups_by_name(payload: dict) -> dict[str, dict]:
    return {group["name"]: group for group in payload["proxy-groups"]}


# --------------------------------------------------------------------------- #
# 认证与选项
# --------------------------------------------------------------------------- #

def test_profile_endpoints_require_authentication(anonymous_client: TestClient) -> None:
    assert anonymous_client.get("/api/config/profile").status_code == 401
    assert (
        anonymous_client.put("/api/config/profile", json=custom_profile()).status_code
        == 401
    )
    assert anonymous_client.post("/api/config/profile/reset").status_code == 401


def test_profile_options_reflect_real_nodes_and_subscriptions(
    client: TestClient, session
) -> None:
    import_links(client, f"{VLESS_LINK}\n{TROJAN_LINK}")
    add_subscription_source(session, "VLESS节点", "机场A")

    trojan = session.scalar(select(Node).where(Node.name == "Trojan节点"))
    assert trojan is not None
    trojan.enabled = False
    session.commit()

    response = client.get("/api/config/profile")
    assert response.status_code == 200, response.text
    payload = response.json()

    assert payload["profile"]["mixed_port"] == DEFAULT_MIXED_PORT
    assert payload["defaults"]["mixed_port"] == DEFAULT_MIXED_PORT
    assert payload["subscriptions"] == ["机场A"]
    assert payload["protocols"] == [
        "vless",
        "vmess",
        "trojan",
        "shadowsocks",
        "anytls",
        "hysteria2",
        "tuic",
    ]
    assert payload["total_nodes"] == 2
    assert payload["enabled_nodes"] == 1
    assert {item["key"] for item in payload["presets"]} == {"safe-default", "minimal"}


# --------------------------------------------------------------------------- #
# 保存、恢复与模板
# --------------------------------------------------------------------------- #

def test_save_and_reset_profile_keeps_output_token(client: TestClient, session) -> None:
    token_before = client.get("/api/config/output-token").json()["token"]

    saved = client.put("/api/config/profile", json=custom_profile(mixed_port=7899))
    assert saved.status_code == 200, saved.text
    assert saved.json()["profile"]["mixed_port"] == 7899

    current = client.get("/api/config/profile").json()
    assert current["profile"]["mixed_port"] == 7899
    assert session.get(AppMeta, PROFILE_KEY) is not None

    token_after = client.get("/api/config/output-token").json()["token"]
    assert token_after == token_before

    reset = client.post("/api/config/profile/reset")
    assert reset.status_code == 200, reset.text
    assert reset.json()["profile"]["mixed_port"] == DEFAULT_MIXED_PORT
    assert session.get(AppMeta, PROFILE_KEY) is None


def test_minimal_preset_can_generate_valid_config(client: TestClient) -> None:
    import_links(client, f"{VLESS_LINK}\n{TROJAN_LINK}")
    options = client.get("/api/config/profile").json()
    minimal = next(item for item in options["presets"] if item["key"] == "minimal")

    saved = client.put("/api/config/profile", json=minimal["profile"])
    assert saved.status_code == 200, saved.text

    generated = client.post("/api/config/generate")
    assert generated.status_code == 200, generated.text
    payload = yaml.safe_load(generated.json()["yaml_text"])
    groups = groups_by_name(payload)

    assert list(groups) == ["代理", "自动选择"]
    assert "自动选择" in groups["代理"]["proxies"]
    assert "DIRECT" in groups["代理"]["proxies"]
    assert groups["自动选择"]["type"] == "url-test"
    assert payload["rules"][-1] == "MATCH,代理"


def test_preview_with_draft_does_not_save_profile(client: TestClient) -> None:
    import_links(client, VLESS_LINK)
    draft = custom_profile(mixed_port=7999)

    preview = client.post("/api/config/preview", json={"profile": draft})
    assert preview.status_code == 200, preview.text
    assert yaml.safe_load(preview.json()["yaml_text"])["mixed-port"] == 7999

    assert client.get("/api/config/profile").json()["profile"]["mixed_port"] == DEFAULT_MIXED_PORT


def test_saved_profile_is_used_by_generate_without_body(client: TestClient) -> None:
    import_links(client, VLESS_LINK)
    draft = custom_profile(
        mixed_port=7899,
        allow_lan=True,
        mode="global",
        log_level="warning",
        ipv6=True,
        dns_nameservers=["9.9.9.9"],
        dns_fallback=["https://1.0.0.1/dns-query"],
        tun_enabled=True,
        tun_stack="gvisor",
        groups=[
            {
                "name": "我的代理",
                "type": "select",
                "candidates": "all",
                "include_direct": True,
            }
        ],
        rules=["GEOIP,LAN,DIRECT,no-resolve", "MATCH,我的代理"],
    )
    assert client.put("/api/config/profile", json=draft).status_code == 200

    generated = client.post("/api/config/generate")
    assert generated.status_code == 200, generated.text
    payload = yaml.safe_load(generated.json()["yaml_text"])

    assert payload["mixed-port"] == 7899
    assert payload["allow-lan"] is True
    assert payload["mode"] == "global"
    assert payload["log-level"] == "warning"
    assert payload["ipv6"] is True
    assert payload["dns"]["nameserver"] == ["9.9.9.9"]
    assert payload["dns"]["fallback"] == ["https://1.0.0.1/dns-query"]
    assert payload["tun"] == {
        "enable": True,
        "stack": "gvisor",
        "auto-route": True,
        "auto-detect-interface": True,
    }
    assert groups_by_name(payload)["我的代理"]["proxies"] == ["DIRECT", "VLESS节点"]


# --------------------------------------------------------------------------- #
# 节点筛选
# --------------------------------------------------------------------------- #

def test_filtered_groups_by_protocol_subscription_and_name(
    client: TestClient, session
) -> None:
    import_links(client, f"{VLESS_LINK}\n{TROJAN_LINK}")
    add_subscription_source(session, "VLESS节点", "机场A")

    draft = custom_profile(
        groups=[
            {
                "name": "VLESS组",
                "type": "select",
                "candidates": "filtered",
                "node_filter": {"protocol": "vless"},
            },
            {
                "name": "机场A组",
                "type": "select",
                "candidates": "filtered",
                "node_filter": {"subscription": "机场A"},
            },
            {
                "name": "名称组",
                "type": "select",
                "candidates": "filtered",
                "node_filter": {"name_contains": "Trojan"},
            },
            {
                "name": "精选",
                "type": "select",
                "candidates": "none",
                "include_groups": ["VLESS组", "机场A组"],
                "include_direct": True,
            },
        ],
        rules=["MATCH,精选"],
    )
    assert client.put("/api/config/profile", json=draft).status_code == 200

    preview = client.post("/api/config/preview")
    assert preview.status_code == 200, preview.text
    groups = groups_by_name(yaml.safe_load(preview.json()["yaml_text"]))

    assert groups["VLESS组"]["proxies"] == ["VLESS节点"]
    assert groups["机场A组"]["proxies"] == ["VLESS节点"]
    assert groups["名称组"]["proxies"] == ["Trojan节点"]
    assert groups["精选"]["proxies"] == ["VLESS组", "机场A组", "DIRECT"]


def test_failed_draft_generation_keeps_previous_config(client: TestClient) -> None:
    import_links(client, VLESS_LINK)
    first = client.post("/api/config/generate")
    assert first.status_code == 200, first.text
    before = client.get("/api/config/current").json()

    draft = custom_profile(
        groups=[
            {
                "name": "仅VMess",
                "type": "select",
                "candidates": "filtered",
                "node_filter": {"protocol": "vmess"},
            }
        ],
        rules=["MATCH,仅VMess"],
    )
    failed = client.post("/api/config/generate", json={"profile": draft})
    assert failed.status_code == 422
    assert "没有任何匹配成员" in failed.json()["detail"]

    after = client.get("/api/config/current").json()
    assert after["checksum"] == before["checksum"]
    assert after["yaml_text"] == before["yaml_text"]


# --------------------------------------------------------------------------- #
# 策略校验
# --------------------------------------------------------------------------- #

def _invalid_profiles() -> list[tuple[str, dict]]:
    duplicate_groups = custom_profile(
        groups=[
            {"name": "重复", "type": "select", "candidates": "all"},
            {"name": "重复", "type": "select", "candidates": "all"},
        ],
        rules=["MATCH,重复"],
    )
    unknown_ref = custom_profile(
        groups=[
            {
                "name": "A",
                "type": "select",
                "candidates": "none",
                "include_groups": ["不存在"],
            }
        ],
        rules=["MATCH,A"],
    )
    cycle = custom_profile(
        groups=[
            {
                "name": "A",
                "type": "select",
                "candidates": "none",
                "include_groups": ["B"],
            },
            {
                "name": "B",
                "type": "select",
                "candidates": "none",
                "include_groups": ["A"],
            },
        ],
        rules=["MATCH,A"],
    )
    url_test_ref = custom_profile(
        groups=[
            {"name": "A", "type": "select", "candidates": "all"},
            {
                "name": "B",
                "type": "url-test",
                "candidates": "all",
                "include_groups": ["A"],
            },
        ],
        rules=["MATCH,A"],
    )
    no_match = custom_profile(rules=["GEOIP,CN,DIRECT"])
    missing_match_target = custom_profile(rules=["MATCH,不存在"])
    return [
        ("duplicate", duplicate_groups),
        ("unknown_ref", unknown_ref),
        ("cycle", cycle),
        ("url_test_ref", url_test_ref),
        ("no_match", no_match),
        ("missing_match_target", missing_match_target),
    ]


@pytest.mark.parametrize(("label", "payload"), _invalid_profiles())
def test_invalid_profiles_are_rejected(client: TestClient, label: str, payload: dict) -> None:
    response = client.put("/api/config/profile", json=copy.deepcopy(payload))
    assert response.status_code == 422, f"{label}: {response.text}"


def test_corrupted_saved_profile_fails_closed(client: TestClient, session) -> None:
    session.add(AppMeta(key=PROFILE_KEY, value="{not-valid-json"))
    session.commit()

    response = client.get("/api/config/profile")
    assert response.status_code == 422
    assert "生成策略无效" in response.json()["detail"]

    assert client.post("/api/config/preview").status_code == 422


def test_default_profile_contains_expected_groups() -> None:
    profile = default_profile()
    assert [group.name for group in profile.groups] == [
        GROUP_SELECT,
        GROUP_AUTO,
        GROUP_FALLBACK,
    ]
    assert profile.rules[-1] == f"MATCH,{GROUP_FALLBACK}"


def test_legacy_saved_profile_without_dns_split_fields_still_loads(
    client: TestClient, session
) -> None:
    legacy = default_profile().model_dump(mode="python")
    for key in (
        "auto_regenerate_on_refresh",
        "enhanced_mode",
        "dns_split_enabled",
        "dns_cn_nameservers",
        "dns_foreign_nameservers",
        "dns_foreign_proxy_group",
        "dns_default_nameservers",
        "dns_proxy_server_nameservers",
    ):
        legacy.pop(key)
    session.add(AppMeta(key=PROFILE_KEY, value=json.dumps(legacy, ensure_ascii=False)))
    session.commit()

    response = client.get("/api/config/profile")
    assert response.status_code == 200, response.text
    profile = response.json()["profile"]
    assert profile["auto_regenerate_on_refresh"] is False
    assert profile["enhanced_mode"] == "fake-ip"
    assert profile["dns_split_enabled"] is False
    assert profile["dns_cn_nameservers"] == [
        "https://dns.alidns.com/dns-query",
        "https://doh.pub/dns-query",
    ]
    assert profile["dns_foreign_nameservers"] == [
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/dns-query",
    ]


def dns_split_profile(**overrides) -> dict:
    payload = custom_profile(
        dns_split_enabled=True,
        dns_cn_nameservers=[
            "https://dns.alidns.com/dns-query",
            "https://doh.pub/dns-query",
        ],
        dns_foreign_nameservers=[
            "https://1.1.1.1/dns-query",
            "https://8.8.8.8/dns-query",
        ],
        dns_foreign_proxy_group=GROUP_AUTO,
        dns_default_nameservers=["223.5.5.5", "119.29.29.29"],
        dns_proxy_server_nameservers=["223.5.5.5", "119.29.29.29"],
    )
    payload.update(overrides)
    return payload


def test_dns_split_profile_accepts_ip_based_policy(client: TestClient) -> None:
    response = client.put("/api/config/profile", json=dns_split_profile())
    assert response.status_code == 200, response.text
    saved = response.json()["profile"]
    assert saved["dns_split_enabled"] is True
    assert saved["dns_foreign_proxy_group"] == GROUP_AUTO


@pytest.mark.parametrize(
    ("label", "overrides", "fragment"),
    [
        ("missing_group", {"dns_foreign_proxy_group": ""}, "必须选择一个"),
        ("direct_group", {"dns_foreign_proxy_group": "DIRECT"}, "DIRECT"),
        (
            "group_with_direct",
            {"dns_foreign_proxy_group": GROUP_SELECT},
            "包含 DIRECT",
        ),
        (
            "unknown_group",
            {"dns_foreign_proxy_group": "不存在的组"},
            "不存在",
        ),
        (
            "hostname_foreign_dns",
            {"dns_foreign_nameservers": ["https://dns.google/dns-query"]},
            "国外 DNS 必须使用 IP",
        ),
        (
            "hostname_default_dns",
            {"dns_default_nameservers": ["https://223.5.5.5/dns-query"]},
            "default-nameserver 必须使用 IP",
        ),
        ("dns_disabled", {"dns_enable": False}, "必须同时启用 DNS"),
    ],
)
def test_dns_split_profile_rejects_unsafe_values(
    client: TestClient, label: str, overrides: dict, fragment: str
) -> None:
    response = client.put("/api/config/profile", json=dns_split_profile(**overrides))
    assert response.status_code == 422, f"{label}: {response.text}"
    assert fragment in response.text
