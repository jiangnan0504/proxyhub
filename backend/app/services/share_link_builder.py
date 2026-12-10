"""节点分享链接生成。

方向与 :mod:`app.services.share_link_parser` 相反：把节点管理里保存的字段
重新编码成可供 v2rayN / v2rayNG / sing-box / Mihomo 等客户端导入的分享链接。
"""

from __future__ import annotations

import base64
import ipaddress
import json
from typing import Any
from urllib.parse import quote, urlencode

from app.models.node import Node
from app.services.share_link_parser import validate_node_fields


def _url_host(host: str) -> str:
    """IPv6 地址在 URL 中必须带方括号。"""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host
    return f"[{address.compressed}]" if address.version == 6 else address.compressed


def _text(params: dict[str, Any], key: str) -> str | None:
    value = params.get(key)
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _put(query: dict[str, str], key: str, value: Any) -> None:
    if value is None:
        return
    text = str(value).strip()
    if text:
        query[key] = text


def _query_text(query: dict[str, str]) -> str:
    return urlencode(query, quote_via=quote) if query else ""


def _suffix(query: dict[str, str], name: str) -> str:
    query_text = _query_text(query)
    return f"?{query_text}#{quote(name, safe='')}" if query_text else f"#{quote(name, safe='')}"


def _vless_link(host: str, port: int, params: dict[str, Any], name: str) -> str:
    query: dict[str, str] = {"encryption": _text(params, "encryption") or "none"}
    security = _text(params, "security")
    if security and security != "none":
        query["security"] = security
    network = _text(params, "network")
    if network and network != "tcp":
        query["type"] = network
    for key, param_key in (
        ("flow", "flow"),
        ("sni", "sni"),
        ("fp", "fingerprint"),
        ("alpn", "alpn"),
        ("host", "ws_host"),
        ("path", "ws_path"),
        ("serviceName", "grpc_service"),
        ("mode", "grpc_mode"),
        ("headerType", "header_type"),
        ("pbk", "reality_public_key"),
        ("sid", "reality_short_id"),
    ):
        _put(query, key, params.get(param_key))
    if params.get("support_x25519_mlkem768"):
        query["support-x25519mlkem768"] = "true"
    if params.get("allow_insecure"):
        query["allowInsecure"] = "1"
    return (
        f"vless://{quote(str(params['uuid']), safe='')}@{_url_host(host)}:{port}"
        f"{_suffix(query, name)}"
    )


def _vmess_link(host: str, port: int, params: dict[str, Any], name: str) -> str:
    network = _text(params, "network") or "tcp"
    payload: dict[str, str] = {
        "v": "2",
        "ps": name,
        "add": host,
        "port": str(port),
        "id": str(params["uuid"]),
        "aid": str(params.get("alter_id") or 0),
        "scy": _text(params, "cipher") or "auto",
        "net": network,
        "type": _text(params, "header_type") or "none",
        "host": _text(params, "ws_host") or "",
        "path": (_text(params, "grpc_service") or "") if network == "grpc" else (_text(params, "ws_path") or ""),
        "tls": _text(params, "tls") or "",
        "sni": _text(params, "sni") or "",
        "alpn": _text(params, "alpn") or "",
        "fp": _text(params, "fingerprint") or "",
    }
    if params.get("allow_insecure"):
        payload["allowInsecure"] = "1"
    encoded = base64.b64encode(
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    return f"vmess://{encoded}"


def _trojan_link(host: str, port: int, params: dict[str, Any], name: str) -> str:
    query: dict[str, str] = {"security": _text(params, "security") or "tls"}
    network = _text(params, "network")
    if network and network != "tcp":
        query["type"] = network
    for key, param_key in (
        ("sni", "sni"),
        ("fp", "fingerprint"),
        ("alpn", "alpn"),
        ("host", "ws_host"),
        ("path", "ws_path"),
        ("serviceName", "grpc_service"),
        ("headerType", "header_type"),
    ):
        _put(query, key, params.get(param_key))
    if params.get("allow_insecure"):
        query["allowInsecure"] = "1"
    return (
        f"trojan://{quote(str(params['password']), safe='')}@{_url_host(host)}:{port}"
        f"{_suffix(query, name)}"
    )


def _shadowsocks_link(host: str, port: int, params: dict[str, Any], name: str) -> str:
    credentials = base64.urlsafe_b64encode(
        f"{params['cipher']}:{params['password']}".encode("utf-8")
    ).decode("ascii").rstrip("=")
    query: dict[str, str] = {}
    plugin = _text(params, "plugin")
    if plugin:
        plugin_opts = _text(params, "plugin_opts")
        _put(query, "plugin", f"{plugin};{plugin_opts}" if plugin_opts else plugin)
    return f"ss://{credentials}@{_url_host(host)}:{port}{_suffix(query, name)}"


def _anytls_link(host: str, port: int, params: dict[str, Any], name: str) -> str:
    query: dict[str, str] = {}
    for key, param_key in (("sni", "sni"), ("alpn", "alpn"), ("fp", "fingerprint")):
        _put(query, key, params.get(param_key))
    if params.get("allow_insecure"):
        query["insecure"] = "1"
    return (
        f"anytls://{quote(str(params['password']), safe='')}@{_url_host(host)}:{port}"
        f"{_suffix(query, name)}"
    )


def _hysteria2_link(host: str, port: int, params: dict[str, Any], name: str) -> str:
    query: dict[str, str] = {}
    for key, param_key in (
        ("sni", "sni"),
        ("alpn", "alpn"),
        ("obfs", "obfs"),
        ("obfs-password", "obfs_password"),
        ("pinSHA256", "pin_sha256"),
        ("mport", "ports"),
        ("up", "up"),
        ("down", "down"),
    ):
        _put(query, key, params.get(param_key))
    if params.get("allow_insecure"):
        query["insecure"] = "1"
    return (
        f"hysteria2://{quote(str(params['password']), safe='')}@{_url_host(host)}:{port}"
        f"{_suffix(query, name)}"
    )


def _tuic_link(host: str, port: int, params: dict[str, Any], name: str) -> str:
    query: dict[str, str] = {}
    for key, param_key in (
        ("token", "token"),
        ("sni", "sni"),
        ("alpn", "alpn"),
        ("congestion_control", "congestion_control"),
        ("udp_relay_mode", "udp_relay_mode"),
        ("heartbeat_interval", "heartbeat_interval"),
        ("request_timeout", "request_timeout"),
        ("ip", "ip"),
    ):
        _put(query, key, params.get(param_key))
    for key, param_key in (
        ("disable_sni", "disable_sni"),
        ("reduce_rtt", "reduce_rtt"),
        ("insecure", "allow_insecure"),
    ):
        if params.get(param_key):
            query[key] = "1"
    userinfo = f"{quote(str(params['uuid']), safe='')}:{quote(str(params['password']), safe='')}"
    return f"tuic://{userinfo}@{_url_host(host)}:{port}{_suffix(query, name)}"


_BUILDERS = {
    "vless": _vless_link,
    "vmess": _vmess_link,
    "trojan": _trojan_link,
    "shadowsocks": _shadowsocks_link,
    "anytls": _anytls_link,
    "hysteria2": _hysteria2_link,
    "tuic": _tuic_link,
}


def build_share_link(node: Node) -> str:
    """把节点记录转换为分享链接；字段不完整时抛出 :class:`ShareLinkError`。"""
    protocol = str(node.protocol or "").strip().lower()
    host, port, params = validate_node_fields(protocol, node.server, node.port, node.params or {})
    name = (node.name or "").strip() or f"{host}:{port}"
    builder = _BUILDERS[protocol]
    return builder(host, port, params, name)
