"""把 3x-ui 入站转换为 ProxyHub 节点分享链接。"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode

from app.services.vps.xui import XuiInbound

IMPORTABLE_PROTOCOLS = frozenset({"vless", "vmess", "trojan", "shadowsocks", "hysteria"})
IMPORTABLE_NETWORKS = frozenset({"tcp", "ws", "grpc", "h2", "http"})
EMPTY_INBOUND_MESSAGE = "入站中没有可导入的客户端"


class InboundNodeImportError(ValueError):
    """入站内容无法安全转换为节点。"""


@dataclass(frozen=True)
class InboundNodeLink:
    name: str
    link: str
    enabled: bool
    client_email: str | None = None


@dataclass(frozen=True)
class _Transport:
    network: str
    security: str
    sni: str
    fingerprint: str
    alpn: str
    reality_public_key: str
    reality_short_id: str
    ws_host: str
    ws_path: str
    grpc_service: str
    header_type: str
    allow_insecure: bool


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any) -> str:
    return str(value or "").strip()


def _first(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        for item in value:
            text = _text(item)
            if text:
                return text
        return ""
    return _text(value)


def _joined(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return ",".join(text for item in value if (text := _text(item)))
    return _text(value).replace(";", ",")


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value).strip().lower()
    if not text:
        return default
    return text in {"1", "true", "yes", "on", "enabled"}


def _url_host(host: str) -> str:
    host = host.strip().strip("[]")
    return f"[{host}]" if ":" in host else host


def _transport(inbound: XuiInbound) -> _Transport:
    stream = inbound.stream_settings
    network = _text(stream.get("network")).lower() or "tcp"
    if network not in IMPORTABLE_NETWORKS:
        raise InboundNodeImportError(
            f"入站传输方式 {network} 暂不支持导入（仅支持 tcp / ws / grpc / h2 / http）"
        )

    security = _text(stream.get("security")).lower()
    if not security:
        security = "tls" if inbound.protocol.lower() == "trojan" else "none"
    if security not in {"none", "tls", "reality", "xtls"}:
        raise InboundNodeImportError(f"入站安全类型 {security} 暂不支持导入")

    tls = _mapping(stream.get("tlsSettings"))
    tls_options = _mapping(tls.get("settings"))
    reality = _mapping(stream.get("realitySettings"))
    reality_options = _mapping(reality.get("settings"))
    ws = _mapping(stream.get("wsSettings"))
    ws_headers = _mapping(ws.get("headers"))
    grpc = _mapping(stream.get("grpcSettings"))
    tcp = _mapping(stream.get("tcpSettings"))
    http = _mapping(stream.get("httpSettings"))

    sni = (
        _text(reality_options.get("serverName"))
        or _first(reality.get("serverNames"))
        or _text(tls.get("serverName"))
    )
    fingerprint = _text(reality_options.get("fingerprint")) or _text(tls_options.get("fingerprint"))
    alpn = _joined(tls.get("alpn"))

    ws_host = _text(ws.get("host")) or _text(ws_headers.get("Host")) or _text(ws_headers.get("host"))
    ws_path = _text(ws.get("path"))
    if network in {"h2", "http"}:
        ws_host = ws_host or _first(http.get("host"))
        ws_path = ws_path or _text(http.get("path"))

    header = _mapping(tcp.get("header"))
    allow_insecure = _as_bool(tls.get("allowInsecure", tls_options.get("allowInsecure")), False)

    return _Transport(
        network=network,
        security=security,
        sni=sni,
        fingerprint=fingerprint,
        alpn=alpn,
        reality_public_key=_text(reality_options.get("publicKey")),
        reality_short_id=_first(reality.get("shortIds")),
        ws_host=ws_host,
        ws_path=ws_path,
        grpc_service=_text(grpc.get("serviceName")),
        header_type=_text(header.get("type")),
        allow_insecure=allow_insecure,
    )


def _clients(inbound: XuiInbound) -> list[dict[str, Any]]:
    protocol = inbound.protocol.lower()
    settings = inbound.settings
    raw_clients = settings.get("clients")
    clients = (
        [dict(item) for item in raw_clients if isinstance(item, dict)]
        if isinstance(raw_clients, list)
        else []
    )
    if clients:
        return clients
    if protocol == "shadowsocks" and _text(settings.get("password")):
        return [settings]
    raise InboundNodeImportError(EMPTY_INBOUND_MESSAGE)


def _node_name(inbound: XuiInbound, client: dict[str, Any], index: int, total: int) -> str:
    base = inbound.remark.strip() or f"{inbound.protocol}-{inbound.port}"
    email = _text(client.get("email"))
    if email and email.lower() != base.lower():
        name = f"{base} · {email}"
    elif total > 1:
        name = f"{base} #{index + 1}"
    else:
        name = base
    return name[:128]


def _vless_link(
    host: str,
    port: int,
    client: dict[str, Any],
    name: str,
    transport: _Transport,
    inbound: XuiInbound,
) -> str:
    uuid_value = _text(client.get("id"))
    if not uuid_value:
        raise InboundNodeImportError("VLESS 客户端缺少 UUID")
    query: dict[str, str] = {
        "encryption": _text(inbound.settings.get("decryption")) or "none",
    }
    if transport.security != "none":
        query["security"] = transport.security
    if transport.network != "tcp":
        query["type"] = transport.network
    if _text(client.get("flow")):
        query["flow"] = _text(client.get("flow"))
    if transport.sni:
        query["sni"] = transport.sni
    if transport.fingerprint:
        query["fp"] = transport.fingerprint
    if transport.alpn:
        query["alpn"] = transport.alpn
    if transport.ws_host:
        query["host"] = transport.ws_host
    if transport.ws_path:
        query["path"] = transport.ws_path
    if transport.grpc_service:
        query["serviceName"] = transport.grpc_service
    if transport.header_type:
        query["headerType"] = transport.header_type
    if transport.reality_public_key:
        query["pbk"] = transport.reality_public_key
    if transport.reality_short_id:
        query["sid"] = transport.reality_short_id
    if transport.security == "reality":
        query["support-x25519mlkem768"] = "true"
    if transport.allow_insecure:
        query["allowInsecure"] = "1"
    query_text = urlencode(query, quote_via=quote)
    return (
        f"vless://{quote(uuid_value, safe='')}@{_url_host(host)}:{port}"
        f"?{query_text}#{quote(name, safe='')}"
    )


def _vmess_link(
    host: str,
    port: int,
    client: dict[str, Any],
    name: str,
    transport: _Transport,
) -> str:
    uuid_value = _text(client.get("id"))
    if not uuid_value:
        raise InboundNodeImportError("VMess 客户端缺少 UUID")
    payload = {
        "v": "2",
        "ps": name,
        "add": host,
        "port": str(port),
        "id": uuid_value,
        "aid": str(client.get("alterId") or 0),
        "scy": _text(client.get("security")) or "auto",
        "net": transport.network,
        "type": transport.header_type or "none",
        "host": transport.ws_host,
        "path": transport.grpc_service if transport.network == "grpc" else transport.ws_path,
        "tls": "tls" if transport.security in {"tls", "reality"} else "",
        "sni": transport.sni,
        "alpn": transport.alpn,
        "fp": transport.fingerprint,
    }
    encoded = base64.b64encode(
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    return f"vmess://{encoded}"


def _trojan_link(
    host: str,
    port: int,
    client: dict[str, Any],
    name: str,
    transport: _Transport,
) -> str:
    password = _text(client.get("password"))
    if not password:
        raise InboundNodeImportError("Trojan 客户端缺少密码")
    query: dict[str, str] = {"security": transport.security}
    if transport.network != "tcp":
        query["type"] = transport.network
    if transport.sni:
        query["sni"] = transport.sni
    if transport.fingerprint:
        query["fp"] = transport.fingerprint
    if transport.alpn:
        query["alpn"] = transport.alpn
    if transport.ws_host:
        query["host"] = transport.ws_host
    if transport.ws_path:
        query["path"] = transport.ws_path
    if transport.grpc_service:
        query["serviceName"] = transport.grpc_service
    if transport.header_type:
        query["headerType"] = transport.header_type
    if transport.allow_insecure:
        query["allowInsecure"] = "1"
    query_text = urlencode(query, quote_via=quote)
    return (
        f"trojan://{quote(password, safe='')}@{_url_host(host)}:{port}"
        f"?{query_text}#{quote(name, safe='')}"
    )


def _shadowsocks_link(
    host: str,
    port: int,
    client: dict[str, Any],
    name: str,
    inbound: XuiInbound,
) -> str:
    method = _text(client.get("method")) or _text(inbound.settings.get("method"))
    password = _text(client.get("password"))
    if not method or not password:
        raise InboundNodeImportError("Shadowsocks 客户端缺少加密方式或密码")
    credentials = base64.urlsafe_b64encode(
        f"{method}:{password}".encode("utf-8")
    ).decode("ascii")
    return (
        f"ss://{credentials.rstrip('=')}@{_url_host(host)}:{port}"
        f"#{quote(name, safe='')}"
    )


def _hysteria2_links(
    inbound: XuiInbound, host: str, clients: list[dict[str, Any]]
) -> list[InboundNodeLink]:
    settings = inbound.settings
    stream = inbound.stream_settings
    hysteria = _mapping(stream.get("hysteriaSettings"))
    version = _text(settings.get("version")) or _text(hysteria.get("version"))
    if version != "2":
        raise InboundNodeImportError("仅支持 Hysteria v2 导入，Hysteria v1 暂不支持")

    tls = _mapping(stream.get("tlsSettings"))
    tls_options = _mapping(tls.get("settings"))
    sni = _text(tls.get("serverName")) or _text(tls_options.get("verifyPeerCertByName"))
    alpn = _joined(tls.get("alpn"))
    pin = _first(tls_options.get("pinnedPeerCertSha256")) or _text(tls_options.get("pinSHA256"))
    allow_insecure = _as_bool(tls.get("allowInsecure", tls_options.get("allowInsecure")), False)
    inbound_enabled = _as_bool(inbound.raw.get("enable"), True)

    result: list[InboundNodeLink] = []
    for index, client in enumerate(clients):
        password = _text(client.get("auth")) or _text(hysteria.get("auth"))
        if not password:
            raise InboundNodeImportError("Hysteria2 客户端缺少认证密码")
        name = _node_name(inbound, client, index, len(clients))
        query: dict[str, str] = {}
        if sni:
            query["sni"] = sni
        if alpn:
            query["alpn"] = alpn
        if pin:
            query["pinSHA256"] = pin
        if allow_insecure:
            query["insecure"] = "1"
        query_text = f"?{urlencode(query, quote_via=quote)}" if query else ""
        link = (
            f"hysteria2://{quote(password, safe='')}@{_url_host(host)}:{inbound.port}"
            f"{query_text}#{quote(name, safe='')}"
        )
        result.append(
            InboundNodeLink(
                name=name,
                link=link,
                enabled=inbound_enabled and _as_bool(client.get("enable"), True),
                client_email=_text(client.get("email")) or None,
            )
        )
    return result


def build_inbound_node_links(inbound: XuiInbound, server_host: str) -> list[InboundNodeLink]:
    """把一个入站中的每个客户端转换成分享链接。"""

    protocol = inbound.protocol.lower()
    if protocol not in IMPORTABLE_PROTOCOLS:
        raise InboundNodeImportError(
            f"入站协议 {inbound.protocol or '未知'} 暂不支持导入节点管理"
        )
    host = _text(server_host)
    if not host:
        raise InboundNodeImportError("服务器地址为空，无法导入节点")

    clients = _clients(inbound)
    if protocol == "hysteria":
        return _hysteria2_links(inbound, host, clients)

    transport = _transport(inbound)
    inbound_enabled = _as_bool(inbound.raw.get("enable"), True)
    result: list[InboundNodeLink] = []
    for index, client in enumerate(clients):
        name = _node_name(inbound, client, index, len(clients))
        if protocol == "vless":
            link = _vless_link(host, inbound.port, client, name, transport, inbound)
        elif protocol == "vmess":
            link = _vmess_link(host, inbound.port, client, name, transport)
        elif protocol == "trojan":
            link = _trojan_link(host, inbound.port, client, name, transport)
        else:
            link = _shadowsocks_link(host, inbound.port, client, name, inbound)
        result.append(
            InboundNodeLink(
                name=name,
                link=link,
                enabled=inbound_enabled and _as_bool(client.get("enable"), True),
                client_email=_text(client.get("email")) or None,
            )
        )
    return result
