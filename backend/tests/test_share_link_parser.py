"""分享链接与订阅内容解析测试。"""

from __future__ import annotations

import base64
import json

import pytest

from app.services.share_link_parser import (
    ShareLinkError,
    compute_fingerprint,
    normalize_params,
    parse_share_link,
    parse_subscription_content,
)

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
UUID_2 = "11111111-2222-3333-4444-555555555555"
SS_CREDENTIALS = "aes-256-gcm:secret-pass"


def b64(text: str, *, urlsafe: bool = False, pad: bool = True) -> str:
    encoder = base64.urlsafe_b64encode if urlsafe else base64.b64encode
    encoded = encoder(text.encode("utf-8")).decode("ascii")
    return encoded if pad else encoded.rstrip("=")


def vmess_link(**overrides: object) -> str:
    payload: dict[str, object] = {
        "v": "2",
        "ps": "东京 01",
        "add": "jp.example.com",
        "port": "443",
        "id": UUID,
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "type": "none",
        "host": "jp.example.com",
        "path": "/vm",
        "tls": "tls",
        "sni": "jp.example.com",
    }
    payload.update(overrides)
    return "vmess://" + b64(json.dumps(payload, ensure_ascii=False))


VLESS_LINK = (
    "vless://" + UUID + "@vl.example.com:443"
    "?encryption=none&security=tls&sni=vl.example.com&type=ws&host=vl.example.com"
    "&path=%2Fws&fp=chrome&flow=xtls-rprx-vision#%F0%9F%87%BA%F0%9F%87%B8%20VL-01"
)
TROJAN_LINK = "trojan://P%40ssw0rd%21@tr.example.com:8443?sni=tr.example.com&type=tcp&allowInsecure=1#TR-01"
SS_SIP002_LINK = "ss://" + b64(SS_CREDENTIALS) + "@ss.example.com:8388#SS-01"
SS_LEGACY_LINK = "ss://" + b64(SS_CREDENTIALS + "@ss.example.com:8388") + "#SS-02"
ANYTLS_LINK = (
    "anytls://P%40ss%3Aword@at.example.com:443"
    "?sni=at.example.com&fp=chrome&alpn=h2%2Chttp%2F1.1&insecure=1#AT-01"
)
HYSTERIA2_LINK = (
    "hysteria2://hy%40pass@hy2.example.com:8443"
    "?sni=hy2.example.com&insecure=1&obfs=salamander&obfs-password=obfs-secret"
    "&alpn=h3&mport=20000-30000&up=50&down=100&pinSHA256=" + "a" * 64 + "#HY2-01"
)
TUIC_LINK = (
    "tuic://" + UUID + ":pa%40ss%3Aword@tuic.example.com:13157"
    "?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=tuic.example.com"
    "&insecure=1&disable_sni=0&reduce_rtt=1&heartbeat=10s&request_timeout=8000"
    "&token=tk-1#TUIC-01"
)


# --------------------------------------------------------------------------- #
# 四种协议的正常解析
# --------------------------------------------------------------------------- #

def test_parse_vless_full_fields() -> None:
    node = parse_share_link(VLESS_LINK)
    assert node.protocol == "vless"
    assert node.server == "vl.example.com"
    assert node.port == 443
    assert node.name == "🇺🇸 VL-01"
    assert node.params["uuid"] == UUID
    assert node.params["security"] == "tls"
    assert node.params["network"] == "ws"
    assert node.params["ws_path"] == "/ws"
    assert node.params["ws_host"] == "vl.example.com"
    assert node.params["sni"] == "vl.example.com"
    assert node.params["flow"] == "xtls-rprx-vision"
    assert node.params["fingerprint"] == "chrome"


def test_parse_vless_minimal_defaults() -> None:
    node = parse_share_link(f"vless://{UUID}@1.2.3.4:80")
    assert node.server == "1.2.3.4"
    assert node.port == 80
    assert node.params == {"uuid": UUID, "encryption": "none"}
    assert node.name == "1.2.3.4:80"


@pytest.mark.parametrize(
    ("raw_value", "expected"),
    [("true", True), ("false", False)],
)
def test_parse_vless_preserves_reality_mlkem_hint(raw_value: str, expected: bool) -> None:
    link = (
        f"vless://{UUID}@reality.example.com:443?security=reality"
        "&sni=www.apple.com&fp=chrome&pbk=public-key&sid=abcd1234"
        f"&support-x25519mlkem768={raw_value}#Reality-01"
    )
    node = parse_share_link(link)

    assert node.params["support_x25519_mlkem768"] is expected


def test_parse_vmess_websocket() -> None:
    node = parse_share_link(vmess_link())
    assert node.protocol == "vmess"
    assert node.name == "东京 01"
    assert node.server == "jp.example.com"
    assert node.port == 443
    assert node.params["uuid"] == UUID
    assert node.params["cipher"] == "auto"
    assert node.params["network"] == "ws"
    assert node.params["ws_path"] == "/vm"
    assert node.params["tls"] == "tls"
    assert "alter_id" not in node.params


def test_parse_vmess_with_alter_id_and_numeric_port() -> None:
    node = parse_share_link(vmess_link(port=8080, aid="64", net="tcp", tls=""))
    assert node.port == 8080
    assert node.params["alter_id"] == 64
    assert "network" not in node.params
    assert "tls" not in node.params


def test_parse_trojan() -> None:
    node = parse_share_link(TROJAN_LINK)
    assert node.protocol == "trojan"
    assert node.server == "tr.example.com"
    assert node.port == 8443
    assert node.name == "TR-01"
    assert node.params["password"] == "P@ssw0rd!"
    assert node.params["security"] == "tls"
    assert node.params["allow_insecure"] is True


def test_parse_shadowsocks_sip002() -> None:
    node = parse_share_link(SS_SIP002_LINK)
    assert node.protocol == "shadowsocks"
    assert node.server == "ss.example.com"
    assert node.port == 8388
    assert node.name == "SS-01"
    assert node.params == {"cipher": "aes-256-gcm", "password": "secret-pass"}


def test_parse_shadowsocks_legacy_base64() -> None:
    node = parse_share_link(SS_LEGACY_LINK)
    assert node.server == "ss.example.com"
    assert node.port == 8388
    assert node.params["password"] == "secret-pass"


def test_parse_shadowsocks_with_plugin() -> None:
    link = SS_SIP002_LINK.replace("#SS-01", "?plugin=obfs-local%3Bobfs%3Dhttp#SS-03")
    node = parse_share_link(link)
    assert node.params["plugin"] == "obfs-local"
    assert node.params["plugin_opts"] == "obfs=http"


def test_parse_anytls_full_fields() -> None:
    node = parse_share_link(ANYTLS_LINK)
    assert node.protocol == "anytls"
    assert node.server == "at.example.com"
    assert node.port == 443
    assert node.name == "AT-01"
    assert node.params["password"] == "P@ss:word"
    assert node.params["sni"] == "at.example.com"
    assert node.params["fingerprint"] == "chrome"
    assert node.params["alpn"] == "h2,http/1.1"
    assert node.params["allow_insecure"] is True


def test_parse_hysteria2_full_fields() -> None:
    node = parse_share_link(HYSTERIA2_LINK)
    assert node.protocol == "hysteria2"
    assert node.server == "hy2.example.com"
    assert node.port == 8443
    assert node.name == "HY2-01"
    assert node.params["password"] == "hy@pass"
    assert node.params["sni"] == "hy2.example.com"
    assert node.params["obfs"] == "salamander"
    assert node.params["obfs_password"] == "obfs-secret"
    assert node.params["alpn"] == "h3"
    assert node.params["ports"] == "20000-30000"
    assert node.params["pin_sha256"] == "a" * 64
    assert node.params["up"] == "50"
    assert node.params["down"] == "100"
    assert node.params["allow_insecure"] is True


def test_parse_hysteria2_hy2_alias() -> None:
    node = parse_share_link(HYSTERIA2_LINK.replace("hysteria2://", "hy2://", 1))
    assert node.protocol == "hysteria2"
    assert node.params["password"] == "hy@pass"


def test_parse_tuic_full_fields() -> None:
    node = parse_share_link(TUIC_LINK)
    assert node.protocol == "tuic"
    assert node.server == "tuic.example.com"
    assert node.port == 13157
    assert node.name == "TUIC-01"
    assert node.params["uuid"] == UUID
    assert node.params["password"] == "pa@ss:word"
    assert node.params["sni"] == "tuic.example.com"
    assert node.params["alpn"] == "h3"
    assert node.params["congestion_control"] == "bbr"
    assert node.params["udp_relay_mode"] == "native"
    assert node.params["allow_insecure"] is True
    assert node.params["disable_sni"] is False
    assert node.params["reduce_rtt"] is True
    assert node.params["heartbeat_interval"] == 10000
    assert node.params["request_timeout"] == 8000
    assert node.params["token"] == "tk-1"


def test_parse_tuic_minimal_and_non_uuid_id() -> None:
    node = parse_share_link("tuic://custom-id:secret@tuic.example.com:443#TUIC-02")
    assert node.params["uuid"] == "custom-id"
    assert node.params["password"] == "secret"
    assert set(node.params) == {"uuid", "password"}


def test_parse_shadowsocks_ipv6_host() -> None:
    node = parse_share_link("ss://" + b64(SS_CREDENTIALS) + "@[2001:db8::1]:8388#SS-IPV6")
    assert node.server == "2001:db8::1"
    assert node.port == 8388


def test_parse_vless_ipv6_host() -> None:
    node = parse_share_link(f"vless://{UUID}@[2001:db8::2]:443?security=tls#V6")
    assert node.server == "2001:db8::2"
    assert node.port == 443


def test_parse_vless_rejects_illegal_host_characters() -> None:
    with pytest.raises(ShareLinkError) as excinfo:
        parse_share_link(f"vless://{UUID}@bad host:443#x")
    assert excinfo.value.code == "invalid_host"


# --------------------------------------------------------------------------- #
# 非法链接
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    ("link", "expected_code"),
    [
        ("http://example.com/sub", "unsupported_scheme"),
        ("socks5://1.2.3.4:1080#x", "unsupported_scheme"),
        ("vless://@example.com:443#x", "missing_field"),
        (f"vless://not-a-uuid@example.com:443#x", "invalid_uuid"),
        (f"vless://{UUID}@example.com:70000#x", "invalid_port"),
        (f"vless://{UUID}@example.com:abc#x", "invalid_port"),
        (f"vless://{UUID}@:443#x", "missing_field"),
        (f"vless://{UUID}@example.com:443?type=quicx#x", "invalid_param_value"),
        ("vmess://!!!not-base64!!!", "invalid_encoding"),
        ("vmess://" + b64("[]"), "invalid_json"),
        ("vmess://" + b64(json.dumps({"add": "a.example.com", "port": 443})), "invalid_uuid"),
        ("vmess://" + b64(json.dumps({"add": "a.example.com", "port": 0, "id": UUID})), "invalid_port"),
        ("trojan://@tr.example.com:443#x", "missing_field"),
        ("trojan://pass@tr.example.com:99999#x", "invalid_port"),
        ("ss://!!!not-base64!!!", "invalid_encoding"),
        ("ss://" + b64("aes-256-gcm@ss.example.com:8388") + "#x", "missing_field"),
        ("ss://" + b64(":pass@ss.example.com:8388") + "#x", "missing_field"),
        ("anytls://@at.example.com:443#x", "missing_field"),
        ("hysteria2://@hy2.example.com:443#x", "missing_field"),
        ("tuic://@tuic.example.com:443#x", "missing_field"),
        (f"tuic://{UUID}@tuic.example.com:443#x", "missing_field"),
        ("hy2://@hy2.example.com:443#x", "missing_field"),
        ("just some text", "invalid_url"),
        ("", "empty_link"),
    ],
)
def test_parse_share_link_rejects_invalid_links(link: str, expected_code: str) -> None:
    with pytest.raises(ShareLinkError) as excinfo:
        parse_share_link(link)
    assert excinfo.value.code == expected_code


def test_error_messages_do_not_leak_credentials() -> None:
    bad_vmess = "vmess://" + b64("not json with " + UUID)
    with pytest.raises(ShareLinkError) as excinfo:
        parse_share_link(bad_vmess)
    assert UUID not in excinfo.value.message
    assert "secret-pass" not in excinfo.value.message
    assert "http" not in excinfo.value.message


# --------------------------------------------------------------------------- #
# 指纹与参数规范化
# --------------------------------------------------------------------------- #

def test_fingerprint_is_stable_for_same_node_with_different_param_order() -> None:
    first = parse_share_link(
        f"vless://{UUID}@EX.example.com:443?security=tls&sni=a.example.com&type=ws&path=%2Fws#A"
    )
    second = parse_share_link(
        f"vless://{UUID}@ex.example.com:443?type=ws&path=%2Fws&sni=a.example.com&security=tls#B"
    )
    assert first.server == second.server == "ex.example.com"
    assert first.fingerprint == second.fingerprint


def test_fingerprint_ignores_node_name() -> None:
    first = parse_share_link(f"trojan://secret@tr.example.com:443#name-one")
    second = parse_share_link(f"trojan://secret@tr.example.com:443#name-two")
    assert first.fingerprint == second.fingerprint


def test_fingerprint_changes_with_port_or_credentials() -> None:
    base = parse_share_link(f"trojan://secret@tr.example.com:443")
    other_port = parse_share_link(f"trojan://secret@tr.example.com:8443")
    other_password = parse_share_link(f"trojan://secret2@tr.example.com:443")
    assert base.fingerprint != other_port.fingerprint
    assert base.fingerprint != other_password.fingerprint
    assert UUID not in base.fingerprint


def test_normalize_params_rejects_unknown_fields() -> None:
    with pytest.raises(ShareLinkError) as excinfo:
        normalize_params("trojan", {"password": "x", "unexpected": "y"})
    assert excinfo.value.code == "invalid_param"
    assert normalize_params("trojan", {"password": "x"}, strict=False) == {"password": "x"}


def test_compute_fingerprint_is_stable_for_equal_inputs() -> None:
    left = compute_fingerprint("trojan", "TR.example.com", 443, {"password": "x", "security": "tls"})
    right = compute_fingerprint("trojan", "tr.example.com", 443, {"security": "tls", "password": "x"})
    assert left == right


# --------------------------------------------------------------------------- #
# 订阅内容解析
# --------------------------------------------------------------------------- #

def test_parse_subscription_plain_lines_with_comments_and_bom() -> None:
    content = "\ufeff# 这是注释\n\n" + VLESS_LINK + "\n// 另一种注释\n" + TROJAN_LINK + "\n\n"
    result = parse_subscription_content(content)
    assert result.content_kind == "plain"
    assert result.parsed_count == 2
    assert result.failed_count == 0
    assert len(result.nodes) == 2


def test_parse_subscription_supports_tuic() -> None:
    result = parse_subscription_content(TUIC_LINK)
    assert result.content_kind == "plain"
    assert result.parsed_count == 1
    assert result.failed_count == 0
    assert result.nodes[0].protocol == "tuic"


def test_parse_subscription_supports_anytls_and_hysteria2() -> None:
    result = parse_subscription_content("\n".join([ANYTLS_LINK, HYSTERIA2_LINK]))
    assert result.content_kind == "plain"
    assert result.parsed_count == 2
    assert result.failed_count == 0
    assert {node.protocol for node in result.nodes} == {"anytls", "hysteria2"}


def test_parse_subscription_base64_payload() -> None:
    payload = "\n".join([VLESS_LINK, TROJAN_LINK, SS_SIP002_LINK])
    wrapped = "\n".join([b64(payload)[index : index + 64] for index in range(0, len(b64(payload)), 64)])
    result = parse_subscription_content(wrapped)
    assert result.content_kind == "base64"
    assert result.parsed_count == 3
    assert result.failed_count == 0


def test_parse_subscription_base64_urlsafe_without_padding() -> None:
    payload = "\n".join([VLESS_LINK, TROJAN_LINK])
    result = parse_subscription_content(b64(payload, urlsafe=True, pad=False))
    assert result.content_kind == "base64"
    assert result.parsed_count == 2


def test_parse_subscription_counts_partial_failures() -> None:
    content = "\n".join([VLESS_LINK, "vless://missing-uuid@bad.example.com:443", TROJAN_LINK, "unknown://x"])
    result = parse_subscription_content(content)
    assert result.parsed_count == 2
    assert result.failed_count == 2
    assert len(result.nodes) == 2
    assert any("第 2 行" in error for error in result.errors)
    assert all(UUID not in error for error in result.errors)
    assert result.error_summary() is not None


def test_parse_subscription_detects_internal_duplicates() -> None:
    content = "\n".join([VLESS_LINK, VLESS_LINK, TROJAN_LINK])
    result = parse_subscription_content(content)
    assert result.parsed_count == 3
    assert result.duplicate_count == 1
    assert len(result.nodes) == 2


def test_parse_subscription_rejects_unknown_format() -> None:
    result = parse_subscription_content("<html><body>403 forbidden</body></html>")
    assert result.content_kind == "unknown"
    assert result.nodes == []
    assert result.errors


def test_parse_subscription_reports_empty_content() -> None:
    result = parse_subscription_content("\n\n   \n")
    assert result.content_kind == "empty"
    assert result.nodes == []
    assert "空" in result.errors[0]


def test_parse_subscription_rejects_base64_without_links() -> None:
    """能解码但不是链接列表的内容仍然算无法识别（不能当成"有效为空"）。"""
    result = parse_subscription_content(b64("hello world, this is not a subscription"))
    assert result.content_kind == "unknown"
    assert result.nodes == []
    assert result.recognized_format is False


def test_parse_subscription_reports_empty_base64_list() -> None:
    """Base64 解出的是空列表（含仅注释）：格式可识别但没有任何节点。"""
    result = parse_subscription_content(b64("\n# 只有注释\n\n"))
    assert result.content_kind == "base64"
    assert result.nodes == []
    assert result.failed_count == 0
    assert result.recognized_format is True
    assert "空" in result.errors[0] or "未包含" in result.errors[0]


def test_parse_subscription_blank_content_is_recognized_but_empty() -> None:
    result = parse_subscription_content("  \n\n\t\n")
    assert result.content_kind == "empty"
    assert result.nodes == []
    assert result.failed_count == 0
    assert result.recognized_format is True


def test_parse_subscription_all_lines_unparsable_is_not_recognized_empty() -> None:
    """识别出是链接列表但全部解析失败：既没有节点也没有"有效为空"的含义。"""
    content = "\n".join(["vless://missing-uuid@a.example.com:443", "trojan://@b.example.com:8443"])
    result = parse_subscription_content(content)
    assert result.content_kind == "plain"
    assert result.nodes == []
    assert result.failed_count == 2
