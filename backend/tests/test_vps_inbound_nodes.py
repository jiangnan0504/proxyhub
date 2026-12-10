"""3x-ui 入站到节点分享链接的转换测试。"""

from __future__ import annotations

import pytest

from app.services.share_link_parser import parse_share_link
from app.services.vps.inbound_nodes import InboundNodeImportError, build_inbound_node_links
from app.services.vps.xui import XuiInbound

UUID = "11111111-2222-4333-8444-555555555555"


def _inbound(**overrides):
    raw = {
        "id": 1,
        "remark": "edge",
        "protocol": "vless",
        "port": 443,
        "enable": True,
        "settings": {"clients": [{"id": UUID, "email": "alice", "enable": True}]},
        "streamSettings": {"network": "tcp", "security": "none"},
    }
    raw.update(overrides)
    return XuiInbound(raw)


def test_vless_reality_is_importable_with_reality_parameters() -> None:
    inbound = _inbound(
        settings={
            "clients": [
                {"id": UUID, "email": "alice", "flow": "xtls-rprx-vision", "enable": True}
            ],
            "decryption": "none",
        },
        streamSettings={
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "serverNames": ["www.apple.com"],
                "shortIds": ["", "abcd1234"],
                "settings": {"publicKey": "public-key", "fingerprint": "chrome"},
            },
        },
    )

    links = build_inbound_node_links(inbound, "203.0.113.10")
    parsed = parse_share_link(links[0].link)

    assert links[0].name == "edge · alice"
    assert links[0].enabled is True
    assert parsed.protocol == "vless"
    assert parsed.params["security"] == "reality"
    assert parsed.params["sni"] == "www.apple.com"
    assert parsed.params["reality_public_key"] == "public-key"
    assert parsed.params["reality_short_id"] == "abcd1234"
    assert parsed.params["support_x25519_mlkem768"] is True
    assert parsed.params["flow"] == "xtls-rprx-vision"
    assert "support-x25519mlkem768=true" in links[0].link


def test_vmess_ws_tls_keeps_transport_and_tls_options() -> None:
    inbound = _inbound(
        protocol="vmess",
        settings={
            "clients": [
                {"id": UUID, "email": "bob", "alterId": 0, "security": "auto", "enable": True}
            ]
        },
        streamSettings={
            "network": "ws",
            "security": "tls",
            "tlsSettings": {"serverName": "cdn.example.com", "settings": {"fingerprint": "chrome"}},
            "wsSettings": {"path": "/socket", "headers": {"Host": "cdn.example.com"}},
        },
    )

    parsed = parse_share_link(build_inbound_node_links(inbound, "203.0.113.10")[0].link)

    assert parsed.protocol == "vmess"
    assert parsed.params["network"] == "ws"
    assert parsed.params["ws_path"] == "/socket"
    assert parsed.params["ws_host"] == "cdn.example.com"
    assert parsed.params["tls"] == "tls"
    assert parsed.params["sni"] == "cdn.example.com"


def test_trojan_grpc_keeps_service_name_and_shadowsocks_keeps_credentials() -> None:
    trojan = _inbound(
        protocol="trojan",
        settings={"clients": [{"password": "secret", "email": "carol", "enable": True}]},
        streamSettings={
            "network": "grpc",
            "security": "tls",
            "tlsSettings": {"serverName": "trojan.example.com"},
            "grpcSettings": {"serviceName": "grpc-svc"},
        },
    )
    parsed_trojan = parse_share_link(build_inbound_node_links(trojan, "203.0.113.10")[0].link)
    assert parsed_trojan.protocol == "trojan"
    assert parsed_trojan.params["grpc_service"] == "grpc-svc"

    shadowsocks = _inbound(
        protocol="shadowsocks",
        settings={
            "method": "aes-256-gcm",
            "password": "fallback",
            "clients": [
                {"method": "aes-128-gcm", "password": "ss-secret", "email": "dave", "enable": False}
            ],
        },
        streamSettings={},
    )
    links = build_inbound_node_links(shadowsocks, "203.0.113.10")
    parsed_ss = parse_share_link(links[0].link)
    assert parsed_ss.protocol == "shadowsocks"
    assert parsed_ss.params["cipher"] == "aes-128-gcm"
    assert parsed_ss.params["password"] == "ss-secret"
    assert links[0].enabled is False


def test_unsupported_transport_is_rejected() -> None:
    inbound = _inbound(
        streamSettings={"network": "xhttp", "security": "tls"},
    )
    with pytest.raises(InboundNodeImportError, match="xhttp"):
        build_inbound_node_links(inbound, "203.0.113.10")


def test_hysteria_v2_is_imported_as_hysteria2() -> None:
    inbound = _inbound(
        protocol="hysteria",
        port=8443,
        settings={
            "version": 2,
            "clients": [{"auth": "hy-secret", "email": "erin", "enable": True}],
        },
        streamSettings={
            "network": "hysteria",
            "security": "tls",
            "hysteriaSettings": {"version": 2},
            "tlsSettings": {
                "serverName": "hy.example.com",
                "alpn": ["h3"],
                "settings": {"pinnedPeerCertSha256": "pin-value"},
            },
        },
    )

    links = build_inbound_node_links(inbound, "203.0.113.10")
    parsed = parse_share_link(links[0].link)

    assert parsed.protocol == "hysteria2"
    assert parsed.params["password"] == "hy-secret"
    assert parsed.params["sni"] == "hy.example.com"
    assert parsed.params["alpn"] == "h3"
    assert parsed.params["pin_sha256"] == "pin-value"
