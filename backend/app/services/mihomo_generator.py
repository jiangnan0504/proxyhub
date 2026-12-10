"""Mihomo（Clash.Meta）配置生成。

原则：
* 直接复用第二阶段已经校验过的节点数据（``Node.protocol`` / ``server`` / ``port`` /
  ``params``），不另建一套节点体系，也不重新解析分享链接。
* **只输出确实存在的字段**：``params`` 里没有的键不会凭空补默认值（例如没有 ``sni``
  就不写 ``servername``，没有 ``security=tls`` 就不写 ``tls: true``）。
  唯一的例外是客户端侧的通用开关（``udp``、``mode`` 等），它们属于生成策略而非节点数据。
* 无法安全映射的节点（缺少必需参数、传输方式不支持）会被**跳过并记录原因**，
  而不是猜测参数或写入可能非法的配置。
* 生成结果必须先通过 :func:`validate_config` 才会交给调用方保存。
"""

from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass, field
from typing import Any, Sequence
from urllib.parse import urlsplit

import yaml

from app.core.redaction import redact_text
from app.models.node import Node, ProxyProtocol
from app.schemas.config import (
    DEFAULT_INTERVAL,
    DEFAULT_MIXED_PORT,
    DEFAULT_TEST_URL,
    DEFAULT_TOLERANCE,
    GROUP_AUTO,
    GROUP_FALLBACK,
    GROUP_SELECT,
    SUPPORTED_GROUP_TYPES,
    ConfigProfile,
    NodeSelector,
    ProxyGroupSettings,
)
from app.services.config_profile import default_profile
from app.services.errors import ConfigurationError

RESERVED_NAMES = frozenset({GROUP_SELECT, GROUP_AUTO, GROUP_FALLBACK, "DIRECT", "REJECT"})

# 我们的解析器可能产生、且 Mihomo 能可靠映射的传输方式。
# 其余（quic / kcp / xhttp / httpupgrade / ws-grpc）本阶段不做映射，节点会被跳过，
# 避免写入无法验证的配置。
SUPPORTED_NETWORKS = frozenset({"tcp", "ws", "grpc", "h2", "http"})

# 内部协议名（与 Node.protocol 一致）
SUPPORTED_PROTOCOL_TYPES = frozenset(item.value for item in ProxyProtocol)

# Mihomo 配置文件中的 type 取值：Shadowsocks 在配置里写作 "ss"，
# 与内部的 "shadowsocks" 不同，校验时必须使用这一组。
SUPPORTED_MIHOMO_TYPES = frozenset({"vless", "vmess", "trojan", "ss", "anytls", "hysteria2", "tuic"})

REQUIRED_PROXY_FIELDS: dict[str, tuple[str, ...]] = {
    "vless": ("uuid",),
    "vmess": ("uuid", "alterId", "cipher"),
    "trojan": ("password",),
    "ss": ("cipher", "password"),
    "anytls": ("password",),
    "hysteria2": ("password",),
    "tuic": ("uuid", "password"),
}

SS_PLUGIN_NAMES = {
    "obfs": "obfs",
    "simple-obfs": "obfs",
    "obfs-local": "obfs",
    "v2ray-plugin": "v2ray-plugin",
    "shadow-tls": "shadow-tls",
}


def _strip_dns_group(value: str) -> str:
    return value.split("#", 1)[0].strip()


def _dns_group_suffix(value: str) -> str:
    if "#" not in value:
        return ""
    return value.rsplit("#", 1)[1].strip()


def _with_dns_proxy_group(value: str, group: str) -> str:
    return f"{_strip_dns_group(value)}#{group}"


def _dns_server_host(value: str) -> str | None:
    candidate = _strip_dns_group(value)
    if not candidate:
        return None
    if "://" in candidate:
        try:
            return urlsplit(candidate).hostname
        except ValueError:
            return None
    if candidate.startswith("["):
        closing = candidate.find("]")
        if closing > 0:
            return candidate[1:closing]
    if candidate.count(":") == 1:
        host, port = candidate.rsplit(":", 1)
        if port.isdigit():
            return host
    return candidate


def _is_ip_dns_server(value: str) -> bool:
    host = _dns_server_host(value)
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _is_plain_ip_dns_server(value: str) -> bool:
    candidate = _strip_dns_group(value)
    if "://" in candidate:
        return False
    return _is_ip_dns_server(candidate)


def _proxy_groups(config: dict[str, Any]) -> dict[str, dict[str, Any]]:
    groups = config.get("proxy-groups")
    if not isinstance(groups, list):
        return {}
    result: dict[str, dict[str, Any]] = {}
    for item in groups:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if name:
            result[name] = item
    return result


def _group_contains_direct(
    groups: dict[str, dict[str, Any]], name: str, visited: set[str] | None = None
) -> bool:
    visited = visited or set()
    if name in visited:
        return False
    visited.add(name)
    group = groups.get(name)
    if group is None:
        return False
    if group.get("include-direct") is True:
        return True
    members = group.get("proxies")
    if not isinstance(members, list):
        return False
    for member in members:
        member_name = str(member).strip()
        if member_name.upper() == "DIRECT":
            return True
        if member_name in groups and _group_contains_direct(groups, member_name, visited):
            return True
    return False

# Shadowsocks 插件参数的键名映射（Mihomo 使用它自己的键名）
SS_PLUGIN_KEY_MAP: dict[str, dict[str, str]] = {
    "obfs": {"obfs": "mode", "mode": "mode", "obfs-host": "host", "host": "host"},
    "v2ray-plugin": {
        "mode": "mode",
        "host": "host",
        "path": "path",
        "tls": "tls",
        "mux": "mux",
        "skip-cert-verify": "skip-cert-verify",
    },
}


class NodeConfigError(Exception):
    """单个节点无法映射为 Mihomo 代理，跳过该节点。"""


@dataclass
class GenerationResult:
    """一次配置生成的结果。"""

    config: dict[str, Any]
    yaml_text: str
    node_count: int
    checksum: str
    warnings: list[str] = field(default_factory=list)
    proxy_names: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# 小工具
# --------------------------------------------------------------------------- #

def _text(value: Any) -> str:
    return str(value or "").strip()


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _split_list(value: Any) -> list[str]:
    text = _text(value)
    if not text:
        return []
    return [part.strip() for part in text.replace(";", ",").split(",") if part.strip()]


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _network_of(params: dict[str, Any]) -> str:
    """取传输方式；缺省视为 tcp。不支持的传输方式直接跳过该节点。"""
    network = _text(params.get("network")).lower() or "tcp"
    if network not in SUPPORTED_NETWORKS:
        raise NodeConfigError(f"暂不支持传输方式 {network}")
    return network


def _apply_transport_options(proxy: dict[str, Any], node: Node, network: str) -> None:
    """按传输方式写入 ws / grpc / h2 / http 的附加参数（只写存在的字段）。"""
    params = node.params or {}

    if network == "tcp":
        return
    if network == "ws":
        proxy["network"] = "ws"
        ws_opts: dict[str, Any] = {}
        if _text(params.get("ws_path")):
            ws_opts["path"] = _text(params["ws_path"])
        if _text(params.get("ws_host")):
            ws_opts["headers"] = {"Host": _text(params["ws_host"])}
        if ws_opts:
            proxy["ws-opts"] = ws_opts
        return
    if network == "grpc":
        proxy["network"] = "grpc"
        if _text(params.get("grpc_service")):
            proxy["grpc-opts"] = {"grpc-service-name": _text(params["grpc_service"])}
        return

    # h2 / http
    proxy["network"] = network
    opts: dict[str, Any] = {}
    hosts = _split_list(params.get("ws_host"))
    if hosts:
        opts["host"] = hosts
    paths = _split_list(params.get("ws_path"))
    if paths:
        opts["path"] = paths
    if opts:
        proxy[f"{network}-opts"] = opts


def _tls_flags(proxy: dict[str, Any], params: dict[str, Any]) -> None:
    """写入 TLS 相关字段；只处理确实存在的值。"""
    security = _text(params.get("security")).lower()
    if security in {"tls", "reality", "xtls"}:
        proxy["tls"] = True

    if _text(params.get("sni")):
        proxy["servername"] = _text(params["sni"])
    if _text(params.get("fingerprint")):
        proxy["client-fingerprint"] = _text(params["fingerprint"])
    alpn = _split_list(params.get("alpn"))
    if alpn:
        proxy["alpn"] = alpn

    if security == "reality":
        reality: dict[str, Any] = {}
        if _text(params.get("reality_public_key")):
            reality["public-key"] = _text(params["reality_public_key"])
        if _text(params.get("reality_short_id")):
            reality["short-id"] = _text(params["reality_short_id"])
        if params.get("support_x25519_mlkem768") is not None:
            reality["support-x25519mlkem768"] = _as_bool(
                params["support_x25519_mlkem768"]
            )
        if reality:
            proxy["reality-opts"] = reality

    if params.get("allow_insecure") is not None:
        proxy["skip-cert-verify"] = _as_bool(params["allow_insecure"])


def _parse_ss_plugin_opts(plugin: str, raw: Any) -> dict[str, Any]:
    """把 ``plugin_opts`` 解析为 Mihomo 的 ``plugin-opts``。

    只映射已知键；未知键按原样保留（值存在则取字符串，缺失则视为开关）。
    """
    options: dict[str, Any] = {}
    mapping = SS_PLUGIN_KEY_MAP.get(plugin, {})

    for part in _text(raw).split(";"):
        item = part.strip()
        if not item:
            continue
        key, separator, value = item.partition("=")
        key = key.strip().lower()
        value = value.strip()
        target = mapping.get(key, key)
        if target in {"tls", "mux", "skip-cert-verify"}:
            options[target] = _as_bool(value) if separator else True
        elif separator and value:
            options[target] = value
        elif not separator:
            options[target] = True
    return options


# --------------------------------------------------------------------------- #
# 单节点映射
# --------------------------------------------------------------------------- #

def build_proxy(node: Node) -> dict[str, Any]:
    """把一个节点映射为 Mihomo 的 proxy 字典；无法映射时抛 :class:`NodeConfigError`。"""
    protocol = _text(node.protocol).lower()
    if protocol not in SUPPORTED_PROTOCOL_TYPES:
        raise NodeConfigError(f"暂不支持协议 {protocol or '（空）'}")

    server = _text(node.server)
    if not server:
        raise NodeConfigError("缺少服务器地址")
    try:
        port = int(node.port)
    except (TypeError, ValueError) as exc:
        raise NodeConfigError("端口不是有效数字") from exc
    if not 1 <= port <= 65535:
        raise NodeConfigError("端口超出 1-65535 范围")

    name = _text(node.name) or f"{server}:{port}"
    params = dict(node.params or {})

    if protocol == ProxyProtocol.shadowsocks.value:
        return _build_shadowsocks(name, server, port, params)
    if protocol == ProxyProtocol.trojan.value:
        return _build_trojan(name, server, port, params)
    if protocol == ProxyProtocol.anytls.value:
        return _build_anytls(name, server, port, params)
    if protocol == ProxyProtocol.hysteria2.value:
        return _build_hysteria2(name, server, port, params)
    if protocol == ProxyProtocol.tuic.value:
        return _build_tuic(name, server, port, params)

    return _build_v2ray_like(protocol, name, server, port, params, node)


def _require(params: dict[str, Any], key: str, label: str) -> str:
    value = _text(params.get(key))
    if not value:
        raise NodeConfigError(f"缺少必需参数 {label}")
    return value


def _build_v2ray_like(
    protocol: str,
    name: str,
    server: str,
    port: int,
    params: dict[str, Any],
    node: Node,
) -> dict[str, Any]:
    uuid = _require(params, "uuid", "uuid")
    proxy: dict[str, Any] = {
        "name": name,
        "type": protocol,
        "server": server,
        "port": port,
        "uuid": uuid,
        "udp": True,
    }

    if protocol == ProxyProtocol.vmess.value:
        try:
            proxy["alterId"] = int(params.get("alter_id", 0))
        except (TypeError, ValueError) as exc:
            raise NodeConfigError("alterId 不是有效数字") from exc
        proxy["cipher"] = _text(params.get("cipher")) or "auto"
        # VMess 的 tls 由解析器保存在 params["tls"]（值为 tls 时才启用）
        if _text(params.get("tls")).lower() in {"tls", "reality"}:
            proxy["tls"] = True
    else:  # vless
        if _text(params.get("flow")):
            proxy["flow"] = _text(params["flow"])
        if _text(params.get("encryption")) and _text(params["encryption"]) != "none":
            proxy["encryption"] = _text(params["encryption"])

    _apply_transport_options(proxy, node, _network_of(params))
    _tls_flags(proxy, params)
    return proxy


def _build_trojan(name: str, server: str, port: int, params: dict[str, Any]) -> dict[str, Any]:
    password = _require(params, "password", "password")
    proxy: dict[str, Any] = {
        "name": name,
        "type": "trojan",
        "server": server,
        "port": port,
        "password": password,
        "udp": True,
    }
    if _text(params.get("sni")):
        proxy["sni"] = _text(params["sni"])
    if _text(params.get("fingerprint")):
        proxy["client-fingerprint"] = _text(params["fingerprint"])
    alpn = _split_list(params.get("alpn"))
    if alpn:
        proxy["alpn"] = alpn
    if params.get("allow_insecure") is not None:
        proxy["skip-cert-verify"] = _as_bool(params["allow_insecure"])

    # trojan 始终承载于 TLS 之上，但传输方式仍可能是 ws/grpc
    fake_node = _NodeView(name=name, server=server, port=port, protocol="trojan", params=params)
    _apply_transport_options(proxy, fake_node, _network_of(params))
    return proxy


def _build_anytls(name: str, server: str, port: int, params: dict[str, Any]) -> dict[str, Any]:
    password = _require(params, "password", "password")
    proxy: dict[str, Any] = {
        "name": name,
        "type": "anytls",
        "server": server,
        "port": port,
        "password": password,
        "udp": True,
    }
    if _text(params.get("sni")):
        proxy["sni"] = _text(params["sni"])
    if _text(params.get("fingerprint")):
        proxy["client-fingerprint"] = _text(params["fingerprint"])
    alpn = _split_list(params.get("alpn"))
    if alpn:
        proxy["alpn"] = alpn
    if params.get("allow_insecure") is not None:
        proxy["skip-cert-verify"] = _as_bool(params["allow_insecure"])
    return proxy


def _build_hysteria2(name: str, server: str, port: int, params: dict[str, Any]) -> dict[str, Any]:
    password = _require(params, "password", "password")
    proxy: dict[str, Any] = {
        "name": name,
        "type": "hysteria2",
        "server": server,
        "port": port,
        "password": password,
    }
    if _text(params.get("sni")):
        proxy["sni"] = _text(params["sni"])
    alpn = _split_list(params.get("alpn"))
    if alpn:
        proxy["alpn"] = alpn
    obfs = _text(params.get("obfs")).lower()
    if obfs and obfs != "none":
        proxy["obfs"] = obfs
        if _text(params.get("obfs_password")):
            proxy["obfs-password"] = _text(params["obfs_password"])
    if _text(params.get("pin_sha256")):
        proxy["fingerprint"] = _text(params["pin_sha256"])
    if _text(params.get("ports")):
        proxy["ports"] = _text(params["ports"])
    if params.get("allow_insecure") is not None:
        proxy["skip-cert-verify"] = _as_bool(params["allow_insecure"])
    return proxy


def _build_tuic(name: str, server: str, port: int, params: dict[str, Any]) -> dict[str, Any]:
    uuid_value = _require(params, "uuid", "uuid")
    password = _require(params, "password", "password")
    proxy: dict[str, Any] = {
        "name": name,
        "type": "tuic",
        "server": server,
        "port": port,
        "uuid": uuid_value,
        "password": password,
    }
    if _text(params.get("token")):
        proxy["token"] = _text(params["token"])
    if _text(params.get("ip")):
        proxy["ip"] = _text(params["ip"])
    if _text(params.get("sni")):
        proxy["sni"] = _text(params["sni"])
    alpn = _split_list(params.get("alpn"))
    if alpn:
        proxy["alpn"] = alpn
    if _text(params.get("congestion_control")):
        proxy["congestion-controller"] = _text(params["congestion_control"])
    if _text(params.get("udp_relay_mode")):
        proxy["udp-relay-mode"] = _text(params["udp_relay_mode"])
    if params.get("disable_sni") is not None:
        proxy["disable-sni"] = _as_bool(params["disable_sni"])
    if params.get("reduce_rtt") is not None:
        proxy["reduce-rtt"] = _as_bool(params["reduce_rtt"])
    if params.get("heartbeat_interval") is not None:
        proxy["heartbeat-interval"] = int(params["heartbeat_interval"])
    if params.get("request_timeout") is not None:
        proxy["request-timeout"] = int(params["request_timeout"])
    if params.get("allow_insecure") is not None:
        proxy["skip-cert-verify"] = _as_bool(params["allow_insecure"])
    return proxy


@dataclass
class _NodeView:
    """给传输层辅助函数用的轻量视图，避免为 trojan 单独重写一遍逻辑。"""

    name: str
    server: str
    port: int
    protocol: str
    params: dict[str, Any]


def _build_shadowsocks(name: str, server: str, port: int, params: dict[str, Any]) -> dict[str, Any]:
    cipher = _require(params, "cipher", "cipher")
    password = _require(params, "password", "password")
    proxy: dict[str, Any] = {
        "name": name,
        "type": "ss",
        "server": server,
        "port": port,
        "cipher": cipher,
        "password": password,
        "udp": True,
    }

    plugin = _text(params.get("plugin")).lower()
    if plugin:
        mapped = SS_PLUGIN_NAMES.get(plugin)
        if mapped is None:
            raise NodeConfigError(f"暂不支持的 Shadowsocks 插件 {plugin}")
        proxy["plugin"] = mapped
        options = _parse_ss_plugin_opts(mapped, params.get("plugin_opts"))
        if options:
            proxy["plugin-opts"] = options
    return proxy


# --------------------------------------------------------------------------- #
# 组装与校验
# --------------------------------------------------------------------------- #

def _unique_name(name: str, used: set[str], reserved: set[str]) -> str:
    candidate = name
    index = 2
    while candidate in used or candidate in reserved:
        candidate = f"{name} #{index}"
        index += 1
    used.add(candidate)
    return candidate


def _node_matches_selector(
    node: Node,
    selector: NodeSelector,
    subscription_names: dict[int, list[str]],
) -> bool:
    if selector.protocol and node.protocol.casefold() != selector.protocol.casefold():
        return False
    if selector.name_contains and selector.name_contains.casefold() not in node.name.casefold():
        return False
    if selector.subscription:
        wanted = selector.subscription.casefold()
        names = subscription_names.get(node.id, [])
        if not any(name.casefold() == wanted for name in names):
            return False
    return True


def _group_members(
    group: ProxyGroupSettings,
    all_names: list[str],
    prepared: list[tuple[Node, dict[str, Any]]],
    subscription_names: dict[int, list[str]],
) -> list[str]:
    members: list[str] = []
    members.extend(group.include_groups)
    if group.include_direct:
        members.append("DIRECT")

    if group.candidates == "all":
        members.extend(all_names)
    elif group.candidates == "filtered":
        members.extend(
            proxy["name"]
            for node, proxy in prepared
            if _node_matches_selector(node, group.node_filter, subscription_names)
        )

    unique: list[str] = []
    for item in members:
        if item not in unique:
            unique.append(item)
    if not unique:
        raise ConfigurationError(
            f"代理组「{group.name}」没有任何匹配成员，未生成配置（上一份可用配置保持不变）"
        )
    return unique


def _assemble(
    prepared: list[tuple[Node, dict[str, Any]]],
    profile: ConfigProfile,
    subscription_names: dict[int, list[str]],
) -> dict[str, Any]:
    proxies = [proxy for _node, proxy in prepared]
    names = [proxy["name"] for proxy in proxies]

    config: dict[str, Any] = {
        "mixed-port": profile.mixed_port,
        "allow-lan": profile.allow_lan,
        "mode": profile.mode,
        "log-level": profile.log_level,
        "ipv6": profile.ipv6,
    }
    if profile.dns_enable:
        dns: dict[str, Any] = {
            "enable": True,
            "ipv6": profile.ipv6,
            "enhanced-mode": profile.enhanced_mode,
        }
        if profile.enhanced_mode == "fake-ip":
            dns["fake-ip-range"] = "198.18.0.1/16"
        if profile.dns_split_enabled:
            foreign_nameservers = [
                _with_dns_proxy_group(item, profile.dns_foreign_proxy_group)
                for item in profile.dns_foreign_nameservers
            ]
            dns["default-nameserver"] = list(profile.dns_default_nameservers)
            dns["proxy-server-nameserver"] = list(profile.dns_proxy_server_nameservers)
            dns["nameserver"] = foreign_nameservers
            dns["nameserver-policy"] = {
                "geosite:cn,private": list(profile.dns_cn_nameservers),
                "geosite:geolocation-!cn": list(foreign_nameservers),
            }
        else:
            dns["nameserver"] = list(profile.dns_nameservers)
            if profile.dns_fallback:
                dns["fallback"] = list(profile.dns_fallback)
        config["dns"] = dns
    if profile.tun_enabled:
        config["tun"] = {
            "enable": True,
            "stack": profile.tun_stack,
            "auto-route": True,
            "auto-detect-interface": True,
        }

    config["proxies"] = proxies
    config["proxy-groups"] = []
    for group in profile.groups:
        item: dict[str, Any] = {
            "name": group.name,
            "type": group.type,
            "proxies": _group_members(group, names, prepared, subscription_names),
        }
        if group.type == "url-test":
            item["url"] = group.url
            item["interval"] = group.interval
            item["tolerance"] = group.tolerance
        config["proxy-groups"].append(item)
    # 自定义直连规则优先于普通规则，确保用户明确要求直连的域名 / IP 不会被
    # 后续的代理规则或 MATCH 覆盖。
    config["rules"] = [
        rule.to_mihomo_rule() for rule in profile.direct_rules
    ] + list(profile.rules)
    return config


def validate_dns_config(config: dict[str, Any]) -> list[str]:
    """校验 DNS 段，重点阻止 ``nameserver-policy`` 将国外查询直连出去。"""
    dns = config.get("dns")
    if dns is None:
        return []
    if not isinstance(dns, dict):
        return ["dns 必须是对象"]

    errors: list[str] = []
    enable = dns.get("enable")
    if enable is not None and not isinstance(enable, bool):
        errors.append("dns.enable 必须是布尔值")
    if enable is not True:
        return errors

    nameservers = dns.get("nameserver")
    if not isinstance(nameservers, list) or not nameservers:
        errors.append("启用 DNS 时 nameserver 必须是非空列表")
    elif any(not isinstance(item, str) or not item.strip() for item in nameservers):
        errors.append("nameserver 中存在空值或非字符串")
        nameservers = []

    fallback = dns.get("fallback")
    if fallback is not None and (
        not isinstance(fallback, list)
        or any(not isinstance(item, str) or not item.strip() for item in fallback)
    ):
        errors.append("dns.fallback 必须是字符串列表")

    enhanced_mode = dns.get("enhanced-mode")
    if enhanced_mode is not None and str(enhanced_mode) not in {"fake-ip", "redir-host"}:
        errors.append("enhanced-mode 必须是 fake-ip 或 redir-host")

    policy = dns.get("nameserver-policy")
    if policy is None:
        return errors
    if not isinstance(policy, dict):
        errors.append("dns.nameserver-policy 必须是对象")
        return errors
    if isinstance(fallback, list) and fallback:
        errors.append("启用 nameserver-policy 时不能同时生成 fallback，否则可能绕过代理 DNS")

    groups = _proxy_groups(config)

    def check_target(value: str, label: str, require_proxy: bool) -> None:
        suffix = _dns_group_suffix(value)
        if not suffix:
            if require_proxy:
                errors.append(f"{label} 必须通过代理组查询，当前缺少 #代理组 后缀")
            return
        if suffix.upper() in {"DIRECT", "REJECT", "GLOBAL"}:
            errors.append(f"{label} 不能使用 {suffix} 作为 DNS 出口")
        elif suffix not in groups:
            errors.append(f"{label} 引用了不存在的 DNS 代理组：{suffix}")
        elif _group_contains_direct(groups, suffix):
            errors.append(f"{label} 的代理组 {suffix} 直接或间接包含 DIRECT，会泄漏 DNS 查询")

    for index, item in enumerate(nameservers, start=1):
        if not _is_ip_dns_server(item):
            errors.append(f"启用 nameserver-policy 时 nameserver[{index}] 必须使用 IP 地址")
        check_target(item, f"nameserver[{index}]", True)

    for key, raw in policy.items():
        key_text = str(key).strip()
        label = f"nameserver-policy[{key_text or '空键'}]"
        if not key_text:
            errors.append("nameserver-policy 存在空键")
            continue
        values = [raw] if isinstance(raw, str) else raw
        if not isinstance(values, list) or not values:
            errors.append(f"{label} 必须是非空字符串列表")
            continue
        if any(not isinstance(item, str) or not item.strip() for item in values):
            errors.append(f"{label} 中存在空值或非字符串")
            continue
        require_proxy = "!cn" in key_text.casefold()
        for item in values:
            if require_proxy and not _is_ip_dns_server(item):
                errors.append(f"{label} 中的国外 DNS 必须使用 IP 地址")
            check_target(item, label, require_proxy)

    for field_name in ("default-nameserver", "proxy-server-nameserver"):
        values = dns.get(field_name)
        if not isinstance(values, list) or not values:
            errors.append(f"启用 nameserver-policy 时 {field_name} 不能为空")
            continue
        if any(not isinstance(item, str) or not item.strip() for item in values):
            errors.append(f"{field_name} 中存在空值或非字符串")
            continue
        if any(not _is_plain_ip_dns_server(item) for item in values):
            errors.append(f"{field_name} 必须全部使用 IP 地址，避免解析循环")

    return errors


def validate_config(config: dict[str, Any], *, include_dns: bool = True) -> list[str]:
    """校验配置文件结构；返回错误列表（空列表表示通过）。"""
    errors: list[str] = validate_dns_config(config) if include_dns else []

    proxies = config.get("proxies")
    if not isinstance(proxies, list) or not proxies:
        return ["配置中没有任何代理节点"]

    seen_names: set[str] = set()
    for index, proxy in enumerate(proxies, start=1):
        if not isinstance(proxy, dict):
            errors.append(f"第 {index} 个代理不是对象")
            continue

        name = _text(proxy.get("name"))
        proxy_type = _text(proxy.get("type"))
        label = name or f"第 {index} 个代理"

        if not name:
            errors.append(f"第 {index} 个代理缺少名称")
        elif name in seen_names:
            errors.append(f"代理名称重复：{name}")
        else:
            seen_names.add(name)

        if proxy_type not in SUPPORTED_MIHOMO_TYPES:
            errors.append(f"{label} 的协议不受支持：{proxy_type or '（空）'}")
            continue

        if not _text(proxy.get("server")):
            errors.append(f"{label} 缺少 server")
        port = proxy.get("port")
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            errors.append(f"{label} 的端口不合法：{port!r}")

        for required in REQUIRED_PROXY_FIELDS[proxy_type]:
            value = proxy.get(required)
            if value is None or (isinstance(value, str) and not value.strip()):
                errors.append(f"{label} 缺少 {required}")

    groups = config.get("proxy-groups")
    if not isinstance(groups, list) or not groups:
        errors.append("配置中没有任何代理组")
    else:
        valid_groups: list[dict[str, Any]] = []
        group_names: list[str] = []
        for group in groups:
            if not isinstance(group, dict):
                errors.append("代理组不是对象")
                continue
            valid_groups.append(group)
            group_label = _text(group.get("name")) or "（未命名代理组）"
            if group_label and group_label not in group_names:
                group_names.append(group_label)
            elif group_label:
                errors.append(f"代理组名称重复：{group_label}")
            group_type = _text(group.get("type"))
            if not group_type:
                errors.append(f"代理组 {group_label} 缺少 type")
            elif group_type not in SUPPORTED_GROUP_TYPES:
                errors.append(f"代理组 {group_label} 的类型不受支持：{group_type}")

        group_name_set = set(group_names)
        group_graph: dict[str, list[str]] = {}
        for group in valid_groups:
            group_label = _text(group.get("name")) or "（未命名代理组）"
            group_type = _text(group.get("type"))
            members = group.get("proxies")
            if not isinstance(members, list) or not members:
                errors.append(f"代理组 {group_label} 没有任何成员")
                continue
            refs: list[str] = []
            for member in members:
                member_name = _text(member)
                if member_name in {"DIRECT", "REJECT"} or member_name in group_name_set or member_name in seen_names:
                    if member_name not in {"DIRECT", "REJECT"} and member_name not in seen_names:
                        refs.append(member_name)
                    continue
                errors.append(f"代理组 {group_label} 引用了不存在的成员：{member_name}")
            if group_type == "url-test":
                url = _text(group.get("url"))
                if not url.startswith(("http://", "https://")):
                    errors.append(f"url-test 代理组 {group_label} 的测速地址不合法")
                interval = group.get("interval")
                if not isinstance(interval, int) or isinstance(interval, bool) or interval < 30:
                    errors.append(f"url-test 代理组 {group_label} 的 interval 不合法")
                tolerance = group.get("tolerance")
                if not isinstance(tolerance, int) or isinstance(tolerance, bool) or tolerance < 0:
                    errors.append(f"url-test 代理组 {group_label} 的 tolerance 不合法")
            group_graph[group_label] = refs

        state: dict[str, int] = {}

        def visit(name: str) -> None:
            status = state.get(name, 0)
            if status == 1:
                errors.append(f"代理组引用存在循环：{name}")
                return
            if status == 2:
                return
            state[name] = 1
            for ref in group_graph.get(name, []):
                visit(ref)
            state[name] = 2

        for name in group_graph:
            visit(name)

    rules = config.get("rules")
    if not isinstance(rules, list) or not rules:
        errors.append("配置中没有任何规则")
    else:
        for rule in rules:
            if not isinstance(rule, str) or not rule.strip():
                errors.append("规则不是有效字符串")
                break
        else:
            last_parts = [part.strip() for part in rules[-1].strip().split(",")]
            if len(last_parts) < 2 or last_parts[0].upper() != "MATCH":
                errors.append("最后一条规则必须是 MATCH，否则未匹配的流量会被拒绝")
            else:
                target = last_parts[1]
                if target not in group_names and target.upper() not in {"DIRECT", "REJECT"}:
                    errors.append(f"最后一条 MATCH 规则引用了不存在的代理组：{target}")

    return errors


def render_yaml(config: dict[str, Any]) -> str:
    """渲染为 YAML 文本（保留插入顺序，允许中文，不折行）。"""
    return yaml.safe_dump(
        config,
        allow_unicode=True,
        sort_keys=False,
        default_flow_style=False,
        width=4096,
    )


def _checksum(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def generate_config(
    nodes: Sequence[Node],
    *,
    profile: ConfigProfile | None = None,
    subscription_names_by_node: dict[int, list[str]] | None = None,
) -> GenerationResult:
    """从节点列表与生成策略生成配置；没有可用节点时抛 :class:`ConfigurationError`。"""
    active_profile = profile or default_profile()
    subscription_names = subscription_names_by_node or {}
    warnings: list[str] = []
    used_names: set[str] = set()
    prepared: list[tuple[Node, dict[str, Any]]] = []
    disabled = 0
    reserved_names = set(RESERVED_NAMES) | {group.name for group in active_profile.groups}

    for node in nodes:
        if not node.enabled:
            disabled += 1
            continue
        try:
            proxy = build_proxy(node)
        except NodeConfigError as exc:
            warnings.append(f"节点「{node.name}」（{node.protocol}）已跳过：{exc}")
            continue
        proxy["name"] = _unique_name(_text(proxy["name"]), used_names, reserved_names)
        prepared.append((node, proxy))

    if disabled:
        warnings.append(f"已忽略 {disabled} 个未启用的节点")

    if not prepared:
        detail = "；".join(warnings[:3]) if warnings else "没有已启用的节点"
        raise ConfigurationError(f"没有任何可用节点，未生成配置（上一份可用配置保持不变）。{detail}")

    config = _assemble(prepared, active_profile, subscription_names)
    errors = validate_config(config)
    if errors:
        summary = "；".join(errors[:3])
        raise ConfigurationError(f"生成的配置未通过校验，未写入任何文件：{summary}")

    text = render_yaml(config)
    return GenerationResult(
        config=config,
        yaml_text=text,
        node_count=len(prepared),
        checksum=_checksum(text),
        # 警告文本可能包含节点名称，统一脱敏后再对外返回或写日志
        warnings=[redact_text(item) for item in warnings],
        proxy_names=[proxy["name"] for _node, proxy in prepared],
    )
