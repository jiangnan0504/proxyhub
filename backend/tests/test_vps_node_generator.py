"""一键生成节点模板测试。"""

from __future__ import annotations

import json

import pytest

from app.services import deepseek_service
from app.services.deepseek_service import DeepSeekConfig
from app.services.errors import ValidationError
from app.services.share_link_parser import parse_share_link
from app.services.vps.inbound_nodes import build_inbound_node_links
from app.services.vps import node_generator
from app.services.vps.xui import XuiInbound


def _deepseek(**overrides) -> DeepSeekConfig:
    values = {
        "api_key": None,
        "base_url": "https://api.deepseek.com",
        "model": "deepseek-chat",
        "timeout": 30.0,
        "source": "environment",
        "api_key_source": "none",
    }
    values.update(overrides)
    if values["api_key"] and values["api_key_source"] == "none":
        values["api_key_source"] = "runtime"
    return DeepSeekConfig(**values)


def _cert() -> node_generator.CertificateContext:
    return node_generator.CertificateContext(
        cert_path="/etc/proxyhub/certs/node.example.com/fullchain.pem",
        key_path="/etc/proxyhub/certs/node.example.com/privkey.pem",
        domain="node.example.com",
    )


def test_auto_without_prompt_builds_vless_reality() -> None:
    result = node_generator.plan_inbound(
        deepseek=_deepseek(),
        preset="auto",
        prompt=None,
        remark=None,
        port=None,
        sni=None,
        context=node_generator.GeneratorContext(used_ports={443, 8443}),
    )

    assert result.preset == "vless-reality"
    assert result.protocol == "vless"
    assert result.port not in {443, 8443}
    assert result.stream_settings["security"] == "reality"
    reality = result.stream_settings["realitySettings"]
    assert reality["target"] == "www.apple.com:443"
    assert reality["settings"]["serverName"] == "www.apple.com"
    assert reality["privateKey"]
    assert reality["settings"]["publicKey"]
    assert len(reality["shortIds"][0]) == 8
    client = result.settings["clients"][0]
    assert client["flow"] == "xtls-rprx-vision"
    assert len(client["id"]) == 36


def test_reality_rejects_incompatible_microsoft_sni() -> None:
    with pytest.raises(ValidationError, match="不兼容"):
        node_generator.plan_inbound(
            deepseek=_deepseek(),
            preset="vless-reality",
            prompt=None,
            remark="reality-edge",
            port=None,
            sni="www.microsoft.com",
            context=node_generator.GeneratorContext(),
        )


def test_local_prompt_extracts_port_and_sni() -> None:
    result = node_generator.plan_inbound(
        deepseek=_deepseek(),
        preset="auto",
        prompt="生成一个 VLESS Reality 节点，端口 45678，SNI apple.com",
        remark="reality-edge",
        port=None,
        sni=None,
        context=node_generator.GeneratorContext(),
    )

    assert result.port == 45678
    assert result.remark == "reality-edge"
    assert result.stream_settings["realitySettings"]["target"] == "apple.com:443"


def test_local_prompt_selects_vless_websocket_tls() -> None:
    result = node_generator.plan_inbound(
        deepseek=_deepseek(),
        preset="auto",
        prompt="生成一个 VLESS WebSocket TLS 节点，走 CDN",
        remark=None,
        port=None,
        sni=None,
        context=node_generator.GeneratorContext(certificate=_cert()),
    )

    assert result.preset == "vless-ws-tls"
    assert result.protocol == "vless"
    assert result.stream_settings["network"] == "ws"
    assert result.stream_settings["security"] == "tls"


def test_tls_presets_require_certificate() -> None:
    with pytest.raises(ValidationError, match="TLS 证书"):
        node_generator.plan_inbound(
            deepseek=_deepseek(),
            preset="hysteria2",
            prompt=None,
            remark=None,
            port=45678,
            sni=None,
            context=node_generator.GeneratorContext(),
        )


def test_hysteria2_uses_certificate_and_udp_schema() -> None:
    result = node_generator.plan_inbound(
        deepseek=_deepseek(),
        preset="hysteria2",
        prompt=None,
        remark="hy2-auto",
        port=45678,
        sni=None,
        context=node_generator.GeneratorContext(certificate=_cert()),
    )

    assert result.protocol == "hysteria"
    assert result.settings["version"] == 2
    assert result.settings["clients"][0]["auth"]
    stream = result.stream_settings
    assert stream["network"] == "hysteria"
    assert stream["hysteriaSettings"]["version"] == 2
    assert stream["tlsSettings"]["serverName"] == "node.example.com"
    assert stream["tlsSettings"]["alpn"] == ["h3"]
    assert stream["tlsSettings"]["certificates"][0]["certificateFile"].endswith("fullchain.pem")

    inbound = XuiInbound(
        {
            "id": 1,
            "remark": result.remark,
            "protocol": result.protocol,
            "port": result.port,
            "enable": True,
            "settings": result.settings,
            "streamSettings": result.stream_settings,
        }
    )
    parsed = parse_share_link(build_inbound_node_links(inbound, "203.0.113.10")[0].link)
    assert parsed.protocol == "hysteria2"
    assert parsed.port == 45678
    assert parsed.params["sni"] == "node.example.com"


def test_shadowsocks_uses_random_password_and_aead() -> None:
    result = node_generator.plan_inbound(
        deepseek=_deepseek(),
        preset="shadowsocks",
        prompt=None,
        remark="ss-auto",
        port=30001,
        sni=None,
        context=node_generator.GeneratorContext(),
    )

    assert result.protocol == "shadowsocks"
    assert result.settings["method"] == "aes-256-gcm"
    assert result.settings["password"]
    assert result.settings["clients"][0]["password"] == result.settings["password"]


def test_anytls_is_rejected_instead_of_faking_support() -> None:
    with pytest.raises(ValidationError, match="AnyTLS"):
        node_generator.plan_inbound(
            deepseek=_deepseek(),
            preset="anytls",
            prompt=None,
            remark=None,
            port=None,
            sni=None,
            context=node_generator.GeneratorContext(),
        )


def test_ai_mode_uses_whitelisted_plan(monkeypatch) -> None:
    monkeypatch.setattr(
        node_generator,
        "_deepseek_plan",
        lambda config, prompt: node_generator.AiPlan(
            preset="shadowsocks", remark="ai-ss", port=32123
        ),
    )
    result = node_generator.plan_inbound(
        deepseek=_deepseek(),
        preset="ai",
        prompt="给我一个兼容性优先的节点",
        remark=None,
        port=None,
        sni=None,
        context=node_generator.GeneratorContext(),
    )

    assert result.source == "deepseek"
    assert result.preset == "shadowsocks"
    assert result.port == 32123
    assert result.remark == "ai-ss"


def test_deepseek_invalid_preset_is_rejected(monkeypatch) -> None:
    monkeypatch.setattr(
        deepseek_service,
        "_request_json",
        lambda *args, **kwargs: {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {"preset": "anytls", "reason": "try unsupported"}
                        )
                    }
                }
            ]
        },
    )
    with pytest.raises(node_generator.AiProviderError, match="不受支持"):
        node_generator._deepseek_plan(_deepseek(api_key="test-key"), "给我一个 anytls 节点")
