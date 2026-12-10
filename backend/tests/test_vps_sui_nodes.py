"""S-UI 一键生成节点模板测试。"""

from __future__ import annotations

import pytest

from app.services.deepseek_service import DeepSeekConfig
from app.services.errors import ValidationError
from app.services.vps import sui_nodes
from app.services.vps.sui import SuiTls


def _deepseek() -> DeepSeekConfig:
    return DeepSeekConfig(
        api_key=None,
        base_url="https://api.deepseek.com",
        model="deepseek-chat",
        timeout=30.0,
        source="environment",
        api_key_source="none",
    )


def _plan(preset: str, *, tls_available: bool = True, sni: str | None = None):
    return sui_nodes.plan_node(
        deepseek=_deepseek(),
        preset=preset,
        prompt=None,
        remark=None,
        port=None,
        sni=sni,
        used_ports={443, 8443},
        used_remarks={"edge"},
        tls_available=tls_available,
    )


def test_sui_generator_options_include_anytls_and_quic_protocols() -> None:
    options = sui_nodes.generator_options(_deepseek())

    ids = {item["id"] for item in options["presets"]}
    assert {
        "anytls",
        "hysteria2",
        "tuic",
        "vless-reality",
        "vless-ws-cdn",
        "shadowsocks",
    } <= ids
    assert all(item["available"] for item in options["presets"])


def test_cdn_preset_uses_cloudflare_https_port_and_ws_path() -> None:
    result = sui_nodes.plan_node(
        deepseek=_deepseek(),
        preset="vless-ws-cdn",
        prompt=None,
        remark=None,
        port=None,
        sni=None,
        used_ports={8443},
        used_remarks=set(),
        tls_available=True,
    )

    assert result.preset == "vless-ws-cdn"
    assert result.cdn is True
    assert result.port in sui_nodes.CDN_HTTPS_PORTS
    assert result.port != 8443
    assert result.inbound_options["transport"]["type"] == "ws"
    assert result.inbound_options["transport"]["path"].startswith("/")
    assert result.client_config["vless"]["uuid"]


def test_cdn_preset_rejects_unsupported_port() -> None:
    with pytest.raises(ValidationError):
        sui_nodes.plan_node(
            deepseek=_deepseek(),
            preset="vless-ws-cdn",
            prompt=None,
            remark=None,
            port=23456,
            sni=None,
            used_ports=set(),
            used_remarks=set(),
            tls_available=True,
        )


def test_cdn_inbound_uses_domain_as_client_address() -> None:
    plan = _plan("vless-ws-cdn")
    plan = sui_nodes.with_tls_domain(plan, "cdn.example.com")
    payload = sui_nodes.build_inbound_payload(
        plan, tls_id=5, server_host="203.0.113.9"
    )

    address = payload["addrs"][0]
    assert payload["listen_port"] == plan.port
    assert address["server"] == "cdn.example.com"
    assert address["server_port"] == plan.port
    assert address["tls"]["server_name"] == "cdn.example.com"


def test_auto_prompt_with_cloudflare_selects_cdn_preset() -> None:
    result = sui_nodes.plan_node(
        deepseek=_deepseek(),
        preset="auto",
        prompt="生成一个 Cloudflare CDN 节点",
        remark=None,
        port=None,
        sni=None,
        used_ports=set(),
        used_remarks=set(),
        tls_available=True,
    )

    assert result.preset == "vless-ws-cdn"
    assert result.cdn is True


def test_auto_without_prompt_prefers_anytls_when_tls_exists() -> None:
    result = sui_nodes.plan_node(
        deepseek=_deepseek(),
        preset="auto",
        prompt=None,
        remark=None,
        port=None,
        sni=None,
        used_ports={443},
        used_remarks=set(),
        tls_available=True,
    )

    assert result.preset == "anytls"
    assert result.protocol == "anytls"
    assert result.port != 443
    assert result.client_config["anytls"]["password"]


def test_auto_without_tls_falls_back_to_shadowsocks() -> None:
    result = sui_nodes.plan_node(
        deepseek=_deepseek(),
        preset="auto",
        prompt=None,
        remark=None,
        port=None,
        sni=None,
        used_ports=set(),
        used_remarks=set(),
        tls_available=False,
    )

    assert result.preset == "shadowsocks"
    assert result.tls_mode == "none"
    assert result.client_config["shadowsocks"]["password"]


def test_tls_protocol_without_tls_is_rejected() -> None:
    with pytest.raises(ValidationError, match="TLS 证书"):
        _plan("anytls", tls_available=False)


def test_anytls_builds_client_and_inbound_payloads() -> None:
    plan = _plan("anytls", sni=None)
    plan = sui_nodes.with_tls_domain(plan, "node.example.com")
    client = sui_nodes.build_client_payload(plan)
    inbound = sui_nodes.build_inbound_payload(
        plan, tls_id=7, server_host="203.0.113.10"
    )

    assert client["name"] == plan.client_name
    assert client["config"]["anytls"]["name"] == plan.client_name
    assert client["config"]["anytls"]["password"]
    assert client["inbounds"] == []
    assert inbound["type"] == "anytls"
    assert inbound["tls_id"] == 7
    assert inbound["tag"] == plan.remark
    assert inbound["padding_scheme"]
    assert inbound["addrs"][0]["server"] == "203.0.113.10"
    assert inbound["addrs"][0]["tls"]["server_name"] == "node.example.com"


def test_hysteria2_and_tuic_use_h3_tls_and_udp_ports() -> None:
    hy2 = _plan("hysteria2")
    hy2 = sui_nodes.with_tls_domain(hy2, "node.example.com")
    tuic = _plan("tuic")
    tuic = sui_nodes.with_tls_domain(tuic, "node.example.com")

    assert sui_nodes.alpn_for(hy2) == ["h3"]
    assert hy2.inbound_options["up_mbps"] == 100
    assert hy2.client_config["hysteria2"]["password"]
    assert sui_nodes.alpn_for(tuic) == ["h3"]
    assert tuic.inbound_options["congestion_control"] == "bbr"
    assert tuic.client_config["tuic"]["uuid"]
    assert tuic.client_config["tuic"]["password"]


def test_vless_reality_generates_keys_and_uses_sni() -> None:
    plan = _plan("vless-reality", sni="apple.com")
    tls = sui_nodes.build_reality_tls_payload(sni=plan.sni or "www.apple.com")

    assert plan.protocol == "vless"
    assert plan.tls_mode == "reality"
    assert plan.client_config["vless"]["uuid"]
    assert plan.client_config["vless"]["flow"] == "xtls-rprx-vision"
    assert tls["server"]["reality"]["enabled"] is True
    assert tls["server"]["reality"]["handshake"]["server"] == "apple.com"
    assert tls["server"]["reality"]["private_key"]
    assert tls["client"]["reality"]["public_key"]
    assert tls["client"]["reality"]["short_id"]


def test_vless_reality_can_use_camouflage_domain_and_local_port() -> None:
    plan = sui_nodes.plan_node(
        deepseek=_deepseek(),
        preset="vless-reality",
        prompt=None,
        remark=None,
        port=None,
        sni=None,
        used_ports=set(),
        used_remarks=set(),
        tls_available=True,
        reality_default_sni="site.example.com",
        reality_target_port=8443,
    )
    tls = sui_nodes.build_reality_tls_payload(
        sni=plan.sni or "", server_port=plan.reality_port
    )
    assert plan.sni == "site.example.com"
    assert plan.reality_port == 8443
    assert tls["server"]["reality"]["handshake"] == {
        "server": "site.example.com",
        "server_port": 8443,
    }


def test_sui_reality_rejects_other_sni_when_camouflage_exists() -> None:
    with pytest.raises(ValidationError, match="必须使用该站点域名"):
        sui_nodes.plan_node(
            deepseek=_deepseek(),
            preset="vless-reality",
            prompt=None,
            remark=None,
            port=None,
            sni="www.apple.com",
            used_ports=set(),
            used_remarks=set(),
            tls_available=True,
            reality_default_sni="site.example.com",
            reality_target_port=8443,
        )


def test_reusable_tls_prefers_matching_reality_and_ignores_unrelated() -> None:
    plain = SuiTls(
        {
            "id": 1,
            "name": "plain",
            "server": {
                "server_name": "node.example.com",
                "certificate_path": "/cert.pem",
                "key_path": "/key.pem",
            },
            "client": {},
        }
    )
    reality = SuiTls(
        {
            "id": 2,
            "name": "reality",
            "server": {
                "server_name": "www.apple.com",
                "reality": {
                    "enabled": True,
                    "handshake": {"server": "www.apple.com", "server_port": 443},
                },
            },
            "client": {},
        }
    )

    assert sui_nodes.find_reusable_tls([plain, reality], mode="tls") is plain
    assert (
        sui_nodes.find_reusable_tls(
            [plain, reality], mode="reality", sni="www.apple.com"
        )
        is reality
    )


def test_reusable_tls_respects_required_alpn() -> None:
    tcp_tls = SuiTls(
        {
            "id": 1,
            "name": "tcp",
            "server": {
                "server_name": "node.example.com",
                "alpn": ["h2", "http/1.1"],
                "certificate_path": "/cert.pem",
                "key_path": "/key.pem",
            },
            "client": {},
        }
    )
    quic_tls = SuiTls(
        {
            "id": 2,
            "name": "quic",
            "server": {
                "server_name": "node.example.com",
                "alpn": ["h3"],
                "certificate_path": "/cert.pem",
                "key_path": "/key.pem",
            },
            "client": {},
        }
    )
    no_alpn = SuiTls(
        {
            "id": 3,
            "name": "plain",
            "server": {
                "server_name": "node.example.com",
                "certificate_path": "/cert.pem",
                "key_path": "/key.pem",
            },
            "client": {},
        }
    )

    assert sui_nodes.find_reusable_tls([tcp_tls], mode="tls", alpn=["h3"]) is None
    assert (
        sui_nodes.find_reusable_tls([tcp_tls, quic_tls], mode="tls", alpn=["h3"])
        is quic_tls
    )
    assert (
        sui_nodes.find_reusable_tls(
            [tcp_tls], mode="tls", alpn=["h2", "http/1.1"]
        )
        is tcp_tls
    )
    assert sui_nodes.find_reusable_tls([no_alpn], mode="tls", alpn=["h3"]) is None
    assert sui_nodes.find_reusable_tls([no_alpn], mode="tls", alpn=["h2"]) is no_alpn
