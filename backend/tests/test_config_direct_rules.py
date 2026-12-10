"""自定义直连规则测试。

覆盖规则规范化、非法输入、重复合并、旧策略兼容，以及生成 YAML 时的优先级。
"""

from __future__ import annotations

import pytest
import yaml
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.schemas.config import (
    GROUP_FALLBACK,
    ConfigProfile,
    DirectRuleSettings,
)
from app.services.config_profile import default_profile

UUID_VLESS = "b831381d-6324-4d53-ad4f-8cda48b30811"
VLESS_LINK = (
    f"vless://{UUID_VLESS}@vless.example.com:443"
    "?security=tls&type=ws&path=%2Fws&host=ws.example.com&sni=vless.example.com#VLESS节点"
)


def profile_payload(**overrides) -> dict:
    payload = default_profile().model_dump(mode="python")
    payload.update(overrides)
    return payload


def import_links(client: TestClient) -> None:
    response = client.post("/api/nodes/import", json={"content": VLESS_LINK})
    assert response.status_code == 200, response.text


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            {"type": "DOMAIN", "value": "Example.COM."},
            "DOMAIN,example.com,DIRECT",
        ),
        (
            {"type": "DOMAIN-SUFFIX", "value": ".Example.COM."},
            "DOMAIN-SUFFIX,example.com,DIRECT",
        ),
        (
            {"type": "DOMAIN-KEYWORD", "value": "OpenAI"},
            "DOMAIN-KEYWORD,openai,DIRECT",
        ),
        (
            {"type": "IP-CIDR", "value": "192.168.1.9/24", "no_resolve": True},
            "IP-CIDR,192.168.1.0/24,DIRECT,no-resolve",
        ),
        (
            {"type": "IP-CIDR6", "value": "2001:db8::1/32"},
            "IP-CIDR6,2001:db8::/32,DIRECT",
        ),
        (
            {"type": "PROCESS-NAME", "value": "Google Chrome"},
            "PROCESS-NAME,Google Chrome,DIRECT",
        ),
        (
            {"type": "GEOIP", "value": "cn", "no_resolve": True},
            "GEOIP,CN,DIRECT,no-resolve",
        ),
    ],
)
def test_direct_rule_normalizes_and_renders(raw: dict, expected: str) -> None:
    assert DirectRuleSettings.model_validate(raw).to_mihomo_rule() == expected


@pytest.mark.parametrize(
    ("raw", "fragment"),
    [
        ({"type": "DOMAIN", "value": "   "}, "不能为空"),
        ({"type": "DOMAIN", "value": "a.example.com,DIRECT"}, "不能包含逗号"),
        ({"type": "DOMAIN", "value": "a.example.com\nb.example.com"}, "不能包含"),
        ({"type": "DOMAIN", "value": "https://example.com"}, "域名格式"),
        ({"type": "DOMAIN", "value": "example.com/path"}, "域名格式"),
        ({"type": "DOMAIN-SUFFIX", "value": "*.example.com"}, "域名格式"),
        ({"type": "DOMAIN-SUFFIX", "value": "bad value"}, "域名格式"),
        ({"type": "IP-CIDR", "value": "2001:db8::/32"}, "IPv4"),
        ({"type": "IP-CIDR6", "value": "192.168.1.0/24"}, "IPv6"),
        ({"type": "IP-CIDR", "value": "not-a-network"}, "网段格式"),
        ({"type": "GEOIP", "value": "CN/../../"}, "GEOIP"),
        ({"type": "DOMAIN", "value": "example.com", "no_resolve": True}, "no-resolve"),
    ],
)
def test_direct_rule_rejects_invalid_values(raw: dict, fragment: str) -> None:
    with pytest.raises(ValidationError) as exc_info:
        DirectRuleSettings.model_validate(raw)
    assert fragment in str(exc_info.value)


def test_duplicate_direct_rules_are_merged_case_insensitively() -> None:
    profile = ConfigProfile.model_validate(
        profile_payload(
            direct_rules=[
                {"type": "DOMAIN-SUFFIX", "value": "Example.com"},
                {"type": "DOMAIN-SUFFIX", "value": ".example.COM."},
                {"type": "DOMAIN", "value": "example.com"},
            ]
        )
    )
    assert [rule.to_mihomo_rule() for rule in profile.direct_rules] == [
        "DOMAIN-SUFFIX,example.com,DIRECT",
        "DOMAIN,example.com,DIRECT",
    ]


def test_combined_rule_limit_is_enforced() -> None:
    rules = ["GEOIP,CN,DIRECT"] * 499 + [f"MATCH,{GROUP_FALLBACK}"]
    with pytest.raises(ValidationError) as exc_info:
        ConfigProfile.model_validate(
            profile_payload(
                direct_rules=[{"type": "DOMAIN-SUFFIX", "value": "example.com"}],
                rules=rules,
            )
        )
    assert "合计不能超过 500 条" in str(exc_info.value)


def test_saved_direct_rules_are_generated_before_other_rules(client: TestClient) -> None:
    import_links(client)
    payload = profile_payload(
        direct_rules=[
            {"type": "DOMAIN-SUFFIX", "value": "LAN.Example.com"},
            {"type": "IP-CIDR", "value": "10.0.0.8/8", "no_resolve": True},
        ]
    )

    saved = client.put("/api/config/profile", json=payload)
    assert saved.status_code == 200, saved.text
    assert saved.json()["profile"]["direct_rules"] == [
        {"type": "DOMAIN-SUFFIX", "value": "lan.example.com", "no_resolve": False},
        {"type": "IP-CIDR", "value": "10.0.0.0/8", "no_resolve": True},
    ]

    generated = client.post("/api/config/generate")
    assert generated.status_code == 200, generated.text
    config = yaml.safe_load(generated.json()["yaml_text"])

    assert config["rules"][:2] == [
        "DOMAIN-SUFFIX,lan.example.com,DIRECT",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    ]
    assert config["rules"][2:] == payload["rules"]
    assert config["rules"][-1] == f"MATCH,{GROUP_FALLBACK}"


def test_preview_draft_direct_rules_do_not_change_saved_profile(client: TestClient) -> None:
    import_links(client)
    draft = profile_payload(
        direct_rules=[{"type": "DOMAIN", "value": "private.example.com"}]
    )

    preview = client.post("/api/config/preview", json={"profile": draft})
    assert preview.status_code == 200, preview.text
    config = yaml.safe_load(preview.json()["yaml_text"])
    assert config["rules"][0] == "DOMAIN,private.example.com,DIRECT"

    current = client.get("/api/config/profile").json()["profile"]
    assert current["direct_rules"] == []


def test_legacy_profile_without_direct_rules_still_loads(client: TestClient) -> None:
    legacy = profile_payload()
    legacy.pop("direct_rules")

    saved = client.put("/api/config/profile", json=legacy)
    assert saved.status_code == 200, saved.text
    assert saved.json()["profile"]["direct_rules"] == []


def test_api_rejects_invalid_direct_rule(client: TestClient) -> None:
    payload = profile_payload(
        direct_rules=[{"type": "IP-CIDR", "value": "2001:db8::/32"}]
    )
    response = client.put("/api/config/profile", json=payload)
    assert response.status_code == 422, response.text
    assert "IPv4" in response.text
