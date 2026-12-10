"""订阅地址安全校验（SSRF 防护）。

规则：
* 仅允许 http / https，且地址中不得包含用户名密码。
* 先对域名做 DNS 解析，再对解析出的每个 IP 做公网校验；
  只校验 URL 字符串是不够的。
* 连接时使用校验通过的 IP，不在连接阶段重新解析，避免 DNS rebinding。
* 每次重定向都会重新走一遍完整校验（见 subscription_fetcher）。
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

ALLOWED_SCHEMES = ("http", "https")

# 明确拒绝的网段（在 ipaddress 的 is_global 判断之外再兜一层）
BLOCKED_IPV4_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "0.0.0.0/8",          # 本网络
        "10.0.0.0/8",         # 私有
        "100.64.0.0/10",      # CGNAT / 云元数据常用段（含 100.100.100.200）
        "127.0.0.0/8",        # 环回
        "169.254.0.0/16",     # 链路本地（含 169.254.169.254 元数据）
        "172.16.0.0/12",      # 私有
        "192.0.0.0/24",       # IETF 协议分配
        "192.0.2.0/24",       # 文档用
        "192.88.99.0/24",     # 6to4 中继
        "192.168.0.0/16",     # 私有
        "198.18.0.0/15",      # 基准测试
        "198.51.100.0/24",    # 文档用
        "203.0.113.0/24",     # 文档用
        "224.0.0.0/4",        # 组播
        "240.0.0.0/4",        # 保留
        "255.255.255.255/32",
    )
)

BLOCKED_IPV6_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "::/128",             # 未指定
        "::1/128",            # 环回
        "64:ff9b::/96",       # NAT64（可能映射到内网）
        "100::/64",           # 丢弃前缀
        "2001:db8::/32",      # 文档用
        "fc00::/7",           # 唯一本地地址
        "fe80::/10",          # 链路本地
        "ff00::/8",           # 组播
    )
)

Resolver = Callable[[str, int], list[str]]


class UnsafeUrlError(ValueError):
    """地址不满足安全要求。"""

    code = "unsafe_url"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


@dataclass(frozen=True)
class ResolvedTarget:
    """经过校验的目标地址。"""

    url: str
    scheme: str
    host: str
    port: int
    request_target: str
    resolved_ips: tuple[str, ...]
    is_ip_literal: bool


def default_resolver(host: str, port: int) -> list[str]:
    """使用系统 DNS 解析主机名，返回去重后的 IP 列表。"""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


def normalize_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """解析 IP，并把 IPv4 映射地址还原为 IPv4。"""
    address = ipaddress.ip_address(value.strip())
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def is_public_ip(value: str) -> bool:
    """判断 IP 是否属于可访问的公网地址。"""
    address = normalize_ip(value)
    networks = BLOCKED_IPV4_NETWORKS if isinstance(address, ipaddress.IPv4Address) else BLOCKED_IPV6_NETWORKS
    for network in networks:
        if address in network:
            return False
    return bool(address.is_global)


def _split_host_port(host: str, port: int | None, scheme: str) -> int:
    if port is None:
        return 443 if scheme == "https" else 80
    if not 1 <= port <= 65535:
        raise UnsafeUrlError("订阅地址的端口不合法")
    return port


def validate_url_structure(url: str) -> str:
    """只做结构校验（不解析 DNS），用于新增/编辑订阅时的即时反馈。"""
    if not url or not url.strip():
        raise UnsafeUrlError("订阅地址不能为空")

    text = url.strip()
    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise UnsafeUrlError("订阅地址格式不正确") from exc

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeUrlError("订阅地址只支持 http 或 https")
    if parts.username or parts.password:
        raise UnsafeUrlError("订阅地址中不应包含用户名或密码")
    if not parts.hostname:
        raise UnsafeUrlError("订阅地址缺少主机名")
    _split_host_port(parts.hostname, _port_or_none(parts), scheme)
    return text


def _port_or_none(parts) -> int | None:
    try:
        return parts.port
    except ValueError as exc:
        raise UnsafeUrlError("订阅地址的端口不合法") from exc


def validate_public_url(url: str, resolver: Resolver | None = None) -> ResolvedTarget:
    """完整校验：结构 + DNS 解析 + 公网 IP 判断。"""
    text = validate_url_structure(url)
    resolve = resolver or default_resolver

    parts = urlsplit(text)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").strip().strip(".").lower()
    port = _split_host_port(host, _port_or_none(parts), scheme)

    try:
        literal = normalize_ip(host)
    except ValueError:
        literal = None

    if literal is not None:
        if not is_public_ip(str(literal)):
            raise UnsafeUrlError("订阅地址指向非公网地址，已拒绝访问")
        resolved = (str(literal),)
        is_literal = True
    else:
        try:
            resolved_ips = resolve(host, port)
        except OSError as exc:
            raise UnsafeUrlError("订阅地址的域名解析失败") from exc
        except UnsafeUrlError:
            raise
        if not resolved_ips:
            raise UnsafeUrlError("订阅地址的域名解析失败")

        normalized = {str(normalize_ip(ip)) for ip in resolved_ips}
        unsafe = sorted(ip for ip in normalized if not is_public_ip(ip))
        if unsafe:
            raise UnsafeUrlError("订阅地址解析到非公网地址，已拒绝访问")
        resolved = tuple(sorted(normalized))
        is_literal = False

    request_target = parts.path or "/"
    if parts.query:
        request_target = f"{request_target}?{parts.query}"

    return ResolvedTarget(
        url=text,
        scheme=scheme,
        host=host,
        port=port,
        request_target=request_target,
        resolved_ips=resolved,
        is_ip_literal=is_literal,
    )