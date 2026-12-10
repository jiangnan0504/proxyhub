"""分享链接解析。

集中处理 vless / vmess / trojan / ss / anytls / hysteria2 / tuic 分享链接，以及常见的订阅内容格式
（Base64 编码的分享链接列表、明文多行分享链接）。

安全约定：
* 解析失败时只返回行号与原因，绝不回显原始链接内容。
* 节点指纹由协议参数计算，不对外暴露，也不用于日志展示。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import re
import uuid as uuid_module
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlsplit

SUPPORTED_PROTOCOLS = ("vless", "vmess", "trojan", "shadowsocks", "anytls", "hysteria2", "tuic")

PROTOCOL_ALIASES = {
    "vless": "vless",
    "vmess": "vmess",
    "trojan": "trojan",
    "ss": "shadowsocks",
    "shadowsocks": "shadowsocks",
    "anytls": "anytls",
    "hysteria2": "hysteria2",
    "hy2": "hysteria2",
    "tuic": "tuic",
}

MAX_ERRORS = 10

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_\-]{0,61}[A-Za-z0-9_])?\.)*"
    r"[A-Za-z0-9_]([A-Za-z0-9_\-]{0,61}[A-Za-z0-9_])?$"
)
BASE64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/=_\-]+$")

KNOWN_NETWORKS = {"tcp", "ws", "grpc", "http", "h2", "quic", "kcp", "httpupgrade", "xhttp", "ws-grpc"}
KNOWN_SECURITY = {"none", "tls", "reality", "xtls"}


class ShareLinkError(ValueError):
    """分享链接不合法。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ParsedNode:
    """解析结果。``params`` 只包含该协议确实支持的字段。"""

    protocol: str
    name: str
    server: str
    port: int
    params: dict[str, Any] = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        return compute_fingerprint(self.protocol, self.server, self.port, self.params)


# --------------------------------------------------------------------------- #
# 参数规范化
# --------------------------------------------------------------------------- #

def _as_text(value: Any) -> str:
    return str(value).strip()


def _as_int(value: Any) -> int:
    return int(str(value).strip())


def _as_bool(value: Any) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _as_millis(value: Any) -> int:
    """把 ``10s`` / ``500ms`` / ``8000`` 统一转换为毫秒整数。"""
    text = str(value).strip().lower()
    try:
        if text.endswith("ms"):
            number = float(text[:-2])
        elif text.endswith("s"):
            number = float(text[:-1]) * 1000
        else:
            number = float(text)
    except ValueError as exc:
        raise ValueError("invalid duration") from exc
    if number < 0 or number > 600000:
        raise ValueError("duration out of range")
    return int(round(number))


PARAM_CONVERTERS: dict[str, dict[str, Callable[[Any], Any]]] = {
    "vless": {
        "uuid": _as_text,
        "encryption": _as_text,
        "security": _as_text,
        "sni": _as_text,
        "flow": _as_text,
        "fingerprint": _as_text,
        "alpn": _as_text,
        "network": _as_text,
        "ws_host": _as_text,
        "ws_path": _as_text,
        "grpc_service": _as_text,
        "grpc_mode": _as_text,
        "header_type": _as_text,
        "reality_public_key": _as_text,
        "reality_short_id": _as_text,
        "support_x25519_mlkem768": _as_bool,
        "allow_insecure": _as_bool,
    },
    "vmess": {
        "uuid": _as_text,
        "alter_id": _as_int,
        "cipher": _as_text,
        "network": _as_text,
        "header_type": _as_text,
        "ws_host": _as_text,
        "ws_path": _as_text,
        "grpc_service": _as_text,
        "tls": _as_text,
        "sni": _as_text,
        "alpn": _as_text,
        "fingerprint": _as_text,
        "allow_insecure": _as_bool,
    },
    "trojan": {
        "password": _as_text,
        "security": _as_text,
        "sni": _as_text,
        "alpn": _as_text,
        "fingerprint": _as_text,
        "network": _as_text,
        "ws_host": _as_text,
        "ws_path": _as_text,
        "grpc_service": _as_text,
        "header_type": _as_text,
        "allow_insecure": _as_bool,
    },
    "shadowsocks": {
        "cipher": _as_text,
        "password": _as_text,
        "plugin": _as_text,
        "plugin_opts": _as_text,
    },
    "anytls": {
        "password": _as_text,
        "sni": _as_text,
        "alpn": _as_text,
        "fingerprint": _as_text,
        "allow_insecure": _as_bool,
    },
    "tuic": {
        "uuid": _as_text,
        "password": _as_text,
        "token": _as_text,
        "sni": _as_text,
        "alpn": _as_text,
        "congestion_control": _as_text,
        "udp_relay_mode": _as_text,
        "disable_sni": _as_bool,
        "reduce_rtt": _as_bool,
        "heartbeat_interval": _as_millis,
        "request_timeout": _as_millis,
        "allow_insecure": _as_bool,
        "ip": _as_text,
    },
    "hysteria2": {
        "password": _as_text,
        "sni": _as_text,
        "alpn": _as_text,
        "allow_insecure": _as_bool,
        "obfs": _as_text,
        "obfs_password": _as_text,
        "pin_sha256": _as_text,
        "ports": _as_text,
        "up": _as_text,
        "down": _as_text,
    },
}

REQUIRED_PARAMS = {
    "vless": ("uuid",),
    "vmess": ("uuid",),
    "trojan": ("password",),
    "shadowsocks": ("cipher", "password"),
    "anytls": ("password",),
    "hysteria2": ("password",),
    "tuic": ("uuid", "password"),
}

FINGERPRINT_EXCLUDED_PARAMS: dict[str, frozenset[str]] = {
    # 名称不属于节点身份，且可能变化
    "vless": frozenset({"remark"}),
    "vmess": frozenset({"remark"}),
    "trojan": frozenset({"remark"}),
    "shadowsocks": frozenset({"remark"}),
    "anytls": frozenset({"remark"}),
    "hysteria2": frozenset({"remark"}),
    "tuic": frozenset({"remark"}),
}


def normalize_params(protocol: str, params: dict[str, Any] | None, *, strict: bool = True) -> dict[str, Any]:
    """按协议允许的字段规范化参数，丢弃空值。"""
    if protocol not in PARAM_CONVERTERS:
        raise ShareLinkError("unsupported_protocol", f"不支持的协议：{protocol}")

    converters = PARAM_CONVERTERS[protocol]
    normalized: dict[str, Any] = {}
    for raw_key, raw_value in (params or {}).items():
        key = str(raw_key).strip()
        if key not in converters:
            if strict:
                raise ShareLinkError("invalid_param", f"{protocol} 不支持参数 {key}")
            continue
        value = raw_value
        if value is None:
            continue
        if isinstance(value, str) and not value.strip():
            continue
        try:
            converted = converters[key](value)
        except (TypeError, ValueError) as exc:
            raise ShareLinkError("invalid_param_value", f"参数 {key} 的取值不合法") from exc
        if isinstance(converted, str) and not converted:
            continue
        normalized[key] = converted

    return normalized


def validate_node_fields(
    protocol: str,
    server: str,
    port: int,
    params: dict[str, Any],
) -> tuple[str, int, dict[str, Any]]:
    """校验节点必需字段，返回规范化后的 (server, port, params)。"""
    if protocol not in SUPPORTED_PROTOCOLS:
        raise ShareLinkError("unsupported_protocol", f"不支持的协议：{protocol}")

    host = _require_host(server)
    valid_port = _require_port(port)
    normalized = normalize_params(protocol, params)

    for required in REQUIRED_PARAMS[protocol]:
        if not normalized.get(required):
            raise ShareLinkError("missing_field", f"{protocol} 节点缺少必要字段 {required}")

    if protocol in {"vless", "vmess"}:
        _require_uuid(str(normalized["uuid"]))

    return host, valid_port, normalized


def compute_fingerprint(protocol: str, server: str, port: int, params: dict[str, Any]) -> str:
    """依据规范化参数计算稳定指纹，用于去重。"""
    excluded = FINGERPRINT_EXCLUDED_PARAMS.get(protocol, frozenset())
    payload = {
        "protocol": protocol,
        "server": str(server).strip().lower(),
        "port": int(port),
        "params": {
            key: value for key, value in sorted((params or {}).items()) if key not in excluded
        },
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# 通用校验
# --------------------------------------------------------------------------- #

def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _require_host(value: str | None) -> str:
    host = (value or "").strip().strip("[]")
    if not host:
        raise ShareLinkError("missing_field", "缺少服务器地址")
    if "/" in host or " " in host:
        raise ShareLinkError("invalid_host", "服务器地址不合法")
    if _is_ip_literal(host):
        # IPv4 / IPv6 字面量（IPv6 形如 2001:db8::1，已去掉方括号）
        return str(ipaddress.ip_address(host))
    if ":" in host:
        raise ShareLinkError("invalid_host", "服务器地址不合法")
    if not HOSTNAME_RE.match(host):
        raise ShareLinkError("invalid_host", "服务器地址不合法")
    return host.lower()


def _url_port(parts) -> int | None:
    """读取 URL 端口，非法端口统一转换为 invalid_port。"""
    try:
        return parts.port
    except ValueError as exc:
        raise ShareLinkError("invalid_port", "端口超出 1-65535 范围") from exc


def _require_port(value: Any) -> int:
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise ShareLinkError("invalid_port", "端口不是有效数字") from exc
    if not 1 <= port <= 65535:
        raise ShareLinkError("invalid_port", "端口超出 1-65535 范围")
    return port


def _require_uuid(value: str) -> str:
    candidate = value.strip()
    try:
        parsed = uuid_module.UUID(candidate)
    except (ValueError, AttributeError, TypeError) as exc:
        raise ShareLinkError("invalid_uuid", "UUID 格式不正确") from exc
    return str(parsed)


def _first(query: dict[str, list[str]], key: str, default: str | None = None) -> str | None:
    values = query.get(key)
    if not values:
        return default
    value = values[0].strip()
    return value or default


def _userinfo(parts) -> str:
    """取 URL 中 ``@`` 前的完整认证串（保留密码中的冒号等字符）。"""
    if "@" not in parts.netloc:
        return ""
    return unquote(parts.netloc.rsplit("@", 1)[0]).strip()


def _validate_network(value: str | None) -> str | None:
    if value is None:
        return None
    lowered = value.strip().lower()
    if lowered not in KNOWN_NETWORKS:
        raise ShareLinkError("invalid_param_value", f"不支持的传输方式：{lowered}")
    return lowered


def _validate_security(value: str | None) -> str | None:
    if value is None:
        return None
    lowered = value.strip().lower()
    if lowered not in KNOWN_SECURITY:
        raise ShareLinkError("invalid_param_value", f"不支持的安全类型：{lowered}")
    return lowered


def _decode_base64_payload(payload: str) -> str | None:
    """尽最大努力解码 Base64，失败返回 None。"""
    cleaned = re.sub(r"\s+", "", payload)
    if not cleaned:
        return None
    cleaned = cleaned.replace("-", "+").replace("_", "/")
    padding = (-len(cleaned)) % 4
    candidate = cleaned + "=" * padding
    try:
        raw = base64.b64decode(candidate, validate=False)
    except (binascii.Error, ValueError):
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


# --------------------------------------------------------------------------- #
# 各协议解析
# --------------------------------------------------------------------------- #

def _detect_scheme(link: str) -> str:
    head = link.split("://", 1)[0].strip().lower() if "://" in link else ""
    return PROTOCOL_ALIASES.get(head, head)


def _parse_vless(link: str) -> ParsedNode:
    parts = urlsplit(link)
    if not parts.username:
        raise ShareLinkError("missing_field", "vless 链接缺少 UUID")

    uuid_value = _require_uuid(unquote(parts.username))
    host = _require_host(parts.hostname)
    port = _require_port(_url_port(parts))

    query = parse_qs(parts.query, keep_blank_values=False)
    params: dict[str, Any] = {"uuid": uuid_value, "encryption": _first(query, "encryption", "none")}

    security = _validate_security(_first(query, "security", "none"))
    if security and security != "none":
        params["security"] = security

    network = _validate_network(_first(query, "type"))
    if network and network != "tcp":
        params["network"] = network

    optional = {
        "sni": _first(query, "sni"),
        "flow": _first(query, "flow"),
        "fingerprint": _first(query, "fp"),
        "alpn": _first(query, "alpn"),
        "ws_host": _first(query, "host"),
        "ws_path": _first(query, "path"),
        "grpc_service": _first(query, "serviceName"),
        "grpc_mode": _first(query, "mode"),
        "header_type": _first(query, "headerType"),
        "reality_public_key": _first(query, "pbk"),
        "reality_short_id": _first(query, "sid"),
        "support_x25519_mlkem768": (
            _first(query, "support-x25519mlkem768")
            or _first(query, "supportX25519Mlkem768")
        ),
    }
    params.update({key: value for key, value in optional.items() if value})

    insecure = _first(query, "allowInsecure")
    if insecure is not None:
        params["allow_insecure"] = _as_bool(insecure)

    name = unquote(parts.fragment).strip() or f"{host}:{port}"
    return ParsedNode("vless", name, host, port, normalize_params("vless", params))


def _parse_vmess(link: str) -> ParsedNode:
    payload = link.split("://", 1)[1]
    payload = payload.split("#", 1)[0].split("?", 1)[0]
    decoded = _decode_base64_payload(payload)
    if decoded is None:
        raise ShareLinkError("invalid_encoding", "vmess 内容不是有效的 Base64 编码")

    try:
        data = json.loads(decoded)
    except json.JSONDecodeError as exc:
        raise ShareLinkError("invalid_json", "vmess 内容不是有效的 JSON") from exc
    if not isinstance(data, dict):
        raise ShareLinkError("invalid_json", "vmess 内容格式不正确")

    host = _require_host(str(data.get("add") or ""))
    port = _require_port(data.get("port"))
    uuid_value = _require_uuid(str(data.get("id") or ""))

    params: dict[str, Any] = {"uuid": uuid_value}
    cipher = str(data.get("scy") or data.get("security") or "").strip()
    if cipher:
        params["cipher"] = cipher

    alter_id = data.get("aid")
    if alter_id not in (None, "", 0, "0"):
        params["alter_id"] = _as_int(alter_id)

    network = _validate_network(str(data.get("net") or "") or None)
    if network and network != "tcp":
        params["network"] = network

    is_grpc = network == "grpc"
    optional = {
        "header_type": str(data.get("type") or "").strip() or None,
        "ws_host": str(data.get("host") or "").strip() or None,
        "ws_path": None if is_grpc else str(data.get("path") or "").strip() or None,
        "grpc_service": str(data.get("path") or "").strip() or None if is_grpc else None,
        "tls": str(data.get("tls") or "").strip() or None,
        "sni": str(data.get("sni") or "").strip() or None,
        "alpn": str(data.get("alpn") or "").strip() or None,
        "fingerprint": str(data.get("fp") or "").strip() or None,
    }
    params.update({key: value for key, value in optional.items() if value})

    insecure = str(data.get("allowInsecure") or data.get("insecure") or "").strip()
    if insecure:
        params["allow_insecure"] = _as_bool(insecure)

    name = str(data.get("ps") or "").strip() or f"{host}:{port}"
    return ParsedNode("vmess", name, host, port, normalize_params("vmess", params))


def _parse_trojan(link: str) -> ParsedNode:
    parts = urlsplit(link)
    if not parts.username:
        raise ShareLinkError("missing_field", "trojan 链接缺少密码")

    password = unquote(parts.username)
    if not password.strip():
        raise ShareLinkError("missing_field", "trojan 链接缺少密码")

    host = _require_host(parts.hostname)
    port = _require_port(_url_port(parts))

    query = parse_qs(parts.query, keep_blank_values=False)
    params: dict[str, Any] = {"password": password, "security": _validate_security(_first(query, "security", "tls")) or "tls"}

    network = _validate_network(_first(query, "type"))
    if network and network != "tcp":
        params["network"] = network

    optional = {
        "sni": _first(query, "sni") or _first(query, "peer"),
        "alpn": _first(query, "alpn"),
        "fingerprint": _first(query, "fp"),
        "ws_host": _first(query, "host"),
        "ws_path": _first(query, "path"),
        "grpc_service": _first(query, "serviceName"),
        "header_type": _first(query, "headerType"),
    }
    params.update({key: value for key, value in optional.items() if value})

    insecure = _first(query, "allowInsecure")
    if insecure is not None:
        params["allow_insecure"] = _as_bool(insecure)

    name = unquote(parts.fragment).strip() or f"{host}:{port}"
    return ParsedNode("trojan", name, host, port, normalize_params("trojan", params))


def _parse_host_port(value: str, *, protocol: str) -> tuple[str, int]:
    text = value.strip()
    if not text:
        raise ShareLinkError("missing_field", f"{protocol} 链接缺少服务器地址")

    if text.startswith("["):  # IPv6
        closing = text.find("]")
        if closing < 0:
            raise ShareLinkError("invalid_host", "服务器地址不合法")
        host = text[1:closing]
        remainder = text[closing + 1 :]
        if not remainder.startswith(":"):
            raise ShareLinkError("missing_field", "缺少端口")
        port_text = remainder[1:]
    else:
        if ":" not in text:
            raise ShareLinkError("missing_field", "缺少端口")
        host, port_text = text.rsplit(":", 1)

    return _require_host(host), _require_port(port_text)


def _parse_ss(link: str) -> ParsedNode:
    body = link.split("://", 1)[1]

    fragment = ""
    if "#" in body:
        body, fragment = body.split("#", 1)

    query_text = ""
    if "?" in body:
        body, query_text = body.split("?", 1)

    body = body.strip()
    if not body:
        raise ShareLinkError("missing_field", "ss 链接内容为空")

    if "@" in body:
        credentials, host_port = body.rsplit("@", 1)
        credentials = credentials.strip()
        if ":" not in credentials:
            decoded = _decode_base64_payload(credentials)
            if decoded is None:
                raise ShareLinkError("invalid_encoding", "ss 加密信息不是有效的 Base64 编码")
            credentials = decoded.strip()
    else:
        decoded = _decode_base64_payload(body)
        if decoded is None:
            raise ShareLinkError("invalid_encoding", "ss 内容不是有效的 Base64 编码")
        decoded = decoded.strip()
        if "@" not in decoded:
            raise ShareLinkError("invalid_url", "ss 链接缺少服务器地址")
        credentials, host_port = decoded.rsplit("@", 1)

    if ":" not in credentials:
        raise ShareLinkError("missing_field", "ss 链接缺少加密方式或密码")
    cipher, password = credentials.split(":", 1)
    cipher = unquote(cipher).strip().lower()
    password = unquote(password).strip()
    if not cipher:
        raise ShareLinkError("missing_field", "ss 链接缺少加密方式")
    if not password:
        raise ShareLinkError("missing_field", "ss 链接缺少密码")

    host, port = _parse_host_port(host_port, protocol="ss")

    params: dict[str, Any] = {"cipher": cipher, "password": password}
    query = parse_qs(query_text, keep_blank_values=False)
    plugin = _first(query, "plugin")
    if plugin:
        plugin_name, _, plugin_opts = plugin.partition(";")
        params["plugin"] = plugin_name.strip()
        if plugin_opts.strip():
            params["plugin_opts"] = plugin_opts.strip()

    name = unquote(fragment).strip() or f"{host}:{port}"
    return ParsedNode("shadowsocks", name, host, port, normalize_params("shadowsocks", params))


def _parse_anytls(link: str) -> ParsedNode:
    parts = urlsplit(link)
    query = parse_qs(parts.query, keep_blank_values=False)
    password = _userinfo(parts) or _first(query, "password") or _first(query, "auth") or ""
    if not password:
        raise ShareLinkError("missing_field", "anytls 链接缺少密码")

    host = _require_host(parts.hostname)
    port = _require_port(_url_port(parts))

    params: dict[str, Any] = {"password": password}
    optional = {
        "sni": _first(query, "sni") or _first(query, "peer"),
        "alpn": _first(query, "alpn"),
        "fingerprint": _first(query, "fp") or _first(query, "fingerprint"),
    }
    params.update({key: value for key, value in optional.items() if value})

    insecure = (
        _first(query, "insecure")
        or _first(query, "allowInsecure")
        or _first(query, "skip-cert-verify")
    )
    if insecure is not None:
        params["allow_insecure"] = _as_bool(insecure)

    name = unquote(parts.fragment).strip() or f"{host}:{port}"
    return ParsedNode("anytls", name, host, port, normalize_params("anytls", params))


def _parse_hysteria2(link: str) -> ParsedNode:
    parts = urlsplit(link)
    query = parse_qs(parts.query, keep_blank_values=False)
    password = _userinfo(parts) or _first(query, "password") or _first(query, "auth") or ""
    if not password:
        raise ShareLinkError("missing_field", "hysteria2 链接缺少密码")

    host = _require_host(parts.hostname)
    port = _require_port(_url_port(parts))

    params: dict[str, Any] = {"password": password}
    optional = {
        "sni": _first(query, "sni") or _first(query, "peer"),
        "alpn": _first(query, "alpn"),
        "obfs": _first(query, "obfs"),
        "obfs_password": (
            _first(query, "obfs-password")
            or _first(query, "obfs_password")
            or _first(query, "obfsParam")
        ),
        "pin_sha256": _first(query, "pinSHA256") or _first(query, "pin_sha256"),
        "ports": _first(query, "mport") or _first(query, "ports"),
        "up": _first(query, "up"),
        "down": _first(query, "down"),
    }
    params.update({key: value for key, value in optional.items() if value})

    insecure = (
        _first(query, "insecure")
        or _first(query, "allowInsecure")
        or _first(query, "skip-cert-verify")
    )
    if insecure is not None:
        params["allow_insecure"] = _as_bool(insecure)

    name = unquote(parts.fragment).strip() or f"{host}:{port}"
    return ParsedNode("hysteria2", name, host, port, normalize_params("hysteria2", params))


def _parse_tuic(link: str) -> ParsedNode:
    parts = urlsplit(link)
    raw_userinfo = _userinfo(parts)
    if not raw_userinfo or ":" not in raw_userinfo:
        raise ShareLinkError("missing_field", "tuic 链接缺少 UUID 或密码")

    uuid_value, password = raw_userinfo.split(":", 1)
    uuid_value = uuid_value.strip()
    password = password.strip()
    if not uuid_value:
        raise ShareLinkError("missing_field", "tuic 链接缺少 UUID")
    if not password:
        raise ShareLinkError("missing_field", "tuic 链接缺少密码")
    try:
        uuid_value = str(uuid_module.UUID(uuid_value))
    except (ValueError, AttributeError, TypeError):
        pass

    host = _require_host(parts.hostname)
    port = _require_port(_url_port(parts))
    query = parse_qs(parts.query, keep_blank_values=False)

    params: dict[str, Any] = {"uuid": uuid_value, "password": password}
    optional = {
        "token": _first(query, "token"),
        "sni": _first(query, "sni") or _first(query, "peer"),
        "alpn": _first(query, "alpn"),
        "congestion_control": (
            _first(query, "congestion_control")
            or _first(query, "congestion-control")
            or _first(query, "congestion")
        ),
        "udp_relay_mode": (
            _first(query, "udp_relay_mode") or _first(query, "udp-relay-mode")
        ),
        "ip": _first(query, "ip"),
    }
    params.update({key: value for key, value in optional.items() if value})

    for key, names in {
        "disable_sni": ("disable_sni", "disable-sni"),
        "reduce_rtt": ("reduce_rtt", "reduce-rtt"),
        "allow_insecure": ("insecure", "allowInsecure", "allow_insecure", "skip-cert-verify"),
        "heartbeat_interval": ("heartbeat_interval", "heartbeat-interval", "heartbeat"),
        "request_timeout": ("request_timeout", "request-timeout"),
    }.items():
        for name in names:
            value = _first(query, name)
            if value is not None:
                params[key] = value
                break

    name = unquote(parts.fragment).strip() or f"{host}:{port}"
    return ParsedNode("tuic", name, host, port, normalize_params("tuic", params))


_PARSERS: dict[str, Callable[[str], ParsedNode]] = {
    "vless": _parse_vless,
    "vmess": _parse_vmess,
    "trojan": _parse_trojan,
    "shadowsocks": _parse_ss,
    "anytls": _parse_anytls,
    "hysteria2": _parse_hysteria2,
    "tuic": _parse_tuic,
}


def parse_share_link(link: str) -> ParsedNode:
    """解析单条分享链接，失败时抛出 ShareLinkError。"""
    text = (link or "").strip()
    if not text:
        raise ShareLinkError("empty_link", "内容为空")
    if "://" not in text:
        raise ShareLinkError("invalid_url", "不是有效的分享链接")

    scheme = _detect_scheme(text)
    parser = _PARSERS.get(scheme)
    if parser is None:
        raise ShareLinkError("unsupported_scheme", f"不支持 {text.split('://', 1)[0]} 类型的链接")

    return parser(text)


# --------------------------------------------------------------------------- #
# 订阅内容解析
# --------------------------------------------------------------------------- #

@dataclass
class SubscriptionParseResult:
    """订阅内容解析结果，附带可读的失败摘要（不含原始内容）。"""

    nodes: list[ParsedNode] = field(default_factory=list)
    content_kind: str = "unknown"
    lines_total: int = 0
    parsed_count: int = 0
    duplicate_count: int = 0
    failed_count: int = 0
    errors: list[str] = field(default_factory=list)
    hidden_error_count: int = 0

    @property
    def has_nodes(self) -> bool:
        return bool(self.nodes)

    @property
    def recognized_format(self) -> bool:
        """内容是否能被识别为受支持的订阅格式（与"是否解析出节点"无关）。

        ``empty``（空白或仅注释）、``plain``、``base64`` 都说明"我们认得这是什么"，
        因此零节点时应记录为"有效但为空"，而不是解析失败。
        """
        return self.content_kind in {"empty", "plain", "base64"}

    def error_summary(self) -> str | None:
        if not self.errors:
            return None
        summary = "；".join(self.errors[:3])
        if self.hidden_error_count:
            summary = f"{summary}；等共 {self.failed_count} 行无法解析"
        return summary


def _strip_comments_and_blanks(lines: list[str]) -> list[tuple[int, str]]:
    candidates: list[tuple[int, str]] = []
    for index, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#") or line.startswith("//") or line.startswith(";"):
            continue
        candidates.append((index, line))
    return candidates


def parse_subscription_content(content: str) -> SubscriptionParseResult:
    """解析订阅内容：支持 Base64 列表与明文多行分享链接。"""
    text = (content or "").lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    candidates = _strip_comments_and_blanks(lines)

    if not candidates:
        return SubscriptionParseResult(
            content_kind="empty",
            lines_total=len(lines),
            errors=["订阅内容为空，未包含任何节点"],
        )

    if any(_detect_scheme(line) in _PARSERS for _, line in candidates):
        content_kind = "plain"
        targets = candidates
    else:
        joined = "".join(line for _, line in candidates)
        if not BASE64_CHARS_RE.match(joined):
            return SubscriptionParseResult(
                content_kind="unknown",
                lines_total=len(lines),
                failed_count=len(candidates),
                errors=["无法识别的订阅内容格式"],
            )
        decoded = _decode_base64_payload(joined)
        if decoded is None:
            return SubscriptionParseResult(
                content_kind="unknown",
                lines_total=len(lines),
                failed_count=len(candidates),
                errors=["订阅内容不是有效的 Base64 编码"],
            )
        decoded_lines = decoded.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        decoded_candidates = _strip_comments_and_blanks(decoded_lines)
        if not decoded_candidates:
            # Base64 解码成功，得到的是"空的链接列表"（全为空白或注释）：
            # 属于格式可识别但没有节点，不能当作解析失败，也不能当作成功更新。
            return SubscriptionParseResult(
                content_kind="base64",
                lines_total=len(lines),
                errors=["Base64 订阅内容解码成功，但未包含任何节点"],
            )
        if not any(_detect_scheme(line) in _PARSERS for _, line in decoded_candidates):
            return SubscriptionParseResult(
                content_kind="unknown",
                lines_total=len(lines),
                failed_count=len(candidates),
                errors=["Base64 解码后未找到受支持的分享链接"],
            )
        content_kind = "base64"
        targets = decoded_candidates

    result = SubscriptionParseResult(content_kind=content_kind, lines_total=len(lines))
    seen: dict[str, ParsedNode] = {}

    for line_number, line in targets:
        try:
            node = parse_share_link(line)
        except ShareLinkError as exc:
            result.failed_count += 1
            if len(result.errors) < MAX_ERRORS:
                result.errors.append(f"第 {line_number} 行：{exc.message}")
            else:
                result.hidden_error_count += 1
            continue
        except Exception:  # noqa: BLE001 - 任何异常都不应中断整批解析
            result.failed_count += 1
            if len(result.errors) < MAX_ERRORS:
                result.errors.append(f"第 {line_number} 行：解析失败")
            else:
                result.hidden_error_count += 1
            continue

        result.parsed_count += 1
        fingerprint = node.fingerprint
        if fingerprint in seen:
            result.duplicate_count += 1
            continue
        seen[fingerprint] = node

    result.nodes = list(seen.values())
    return result
