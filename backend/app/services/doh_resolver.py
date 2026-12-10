"""通过 DNS over HTTPS（RFC 8484）解析订阅域名。

为什么需要它：

* 容器或宿主机的系统 DNS 可能被 Clash / Mihomo 的 fake-IP、或路由器上的透明
  DNS 重定向劫持，把公网订阅域名解析成 ``198.18.0.0/15`` 之类的地址。
  ``url_safety`` 会正确拒绝这类目标，但订阅也就再也刷新不了。
* DoH 用 HTTPS 承载 DNS 报文，不经过明文 53 端口，因此不受这类 DNS 劫持影响。

安全约定（与 ``url_safety`` 配合，不放宽 SSRF 策略）：

* DoH 服务地址来自部署配置（由管理员决定），不是用户输入；默认使用 IP 形式，
  这样连"解析 DoH 服务自己"都不依赖系统 DNS。
* 只允许 ``https``；仅当主机是回环地址时允许 ``http``（供本地集成测试使用）。
* 不使用 ``urllib``，因此不会读取 ``HTTP(S)_PROXY`` 等环境变量，也不会自动跟随
  重定向；一次请求只连一个地址。
* 请求有连接/读取超时，响应体有大小上限。
* DoH 返回的 IP 仍然逐个经过 ``url_safety.is_public_ip`` 校验：内网地址、fake-IP
  一样会被拒绝，DoH 只解决"解析被污染"，不解决"目标不安全"。
"""

from __future__ import annotations

import http.client
import ipaddress
import logging
import secrets
import socket
import ssl
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from app.services.url_safety import Resolver, default_resolver, normalize_ip

if TYPE_CHECKING:  # pragma: no cover - 仅用于类型检查
    from app.core.config import Settings

logger = logging.getLogger(__name__)

DNS_TYPE_A = 1
DNS_TYPE_AAAA = 28
DNS_CLASS_IN = 1
DNS_RCODE_NOERROR = 0
DNS_RCODE_NXDOMAIN = 3

QUERY_TYPES = (DNS_TYPE_A, DNS_TYPE_AAAA)
DEFAULT_DOH_PATH = "/dns-query"
DEFAULT_DOH_TIMEOUT = 5.0
DEFAULT_DOH_MAX_BYTES = 64 * 1024

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

DNS_HEADER_LENGTH = 12
DNS_FLAG_QR = 0x8000
DNS_FLAG_TC = 0x0200
DNS_FLAG_RD = 0x0100
DNS_RCODE_MASK = 0x000F
DNS_NAME_POINTER_MASK = 0xC0


class DohError(OSError):
    """DoH 解析失败。

    继承 ``OSError``，这样 ``url_safety.validate_public_url`` 会把 DoH 失败
    与系统 DNS 失败同等处理（统一转成"域名解析失败"），调用方不需要额外分支。
    """

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class DohNoRecord(DohError):
    """DoH 服务明确回答"没有这条记录"（NXDOMAIN 或空答案）。"""


@dataclass(frozen=True)
class DohEndpoint:
    """经过校验的 DoH 服务地址。"""

    scheme: str
    host: str
    port: int
    path: str

    @property
    def url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        default_port = 443 if self.scheme == "https" else 80
        if self.port == default_port:
            return f"{self.scheme}://{host}{self.path}"
        return f"{self.scheme}://{host}:{self.port}{self.path}"

    @property
    def host_header(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        default_port = 443 if self.scheme == "https" else 80
        if self.port == default_port:
            return host
        return f"{host}:{self.port}"


@dataclass(frozen=True)
class DohConfig:
    """DoH 客户端配置。"""

    url: str
    timeout: float = DEFAULT_DOH_TIMEOUT
    max_bytes: int = DEFAULT_DOH_MAX_BYTES
    # DoH 不可用时是否回退到系统 DNS（解析结果同样要过公网校验，因此回退不放宽安全策略）
    fallback: Resolver | None = None


def _is_loopback_host(host: str) -> bool:
    if host.strip().lower() in LOOPBACK_HOSTS:
        return True
    try:
        return normalize_ip(host).is_loopback
    except ValueError:
        return False


def parse_doh_url(url: str) -> DohEndpoint:
    """校验并拆解 DoH 地址；不合法时抛出 ``ValueError``。"""
    text = (url or "").strip()
    if not text:
        raise ValueError("DoH 地址不能为空")
    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise ValueError("DoH 地址格式不正确") from exc

    scheme = parts.scheme.lower()
    if scheme not in ("https", "http"):
        raise ValueError("DoH 地址只支持 https")
    if parts.username or parts.password:
        raise ValueError("DoH 地址中不应包含用户名或密码")
    host = (parts.hostname or "").strip().strip(".").lower()
    if not host:
        raise ValueError("DoH 地址缺少主机名")
    if scheme == "http" and not _is_loopback_host(host):
        raise ValueError("DoH 地址必须使用 https（仅回环地址允许 http，供本地测试使用）")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("DoH 地址的端口不合法") from exc

    path = parts.path or DEFAULT_DOH_PATH
    if parts.query:
        path = f"{path}?{parts.query}"
    return DohEndpoint(
        scheme=scheme,
        host=host,
        port=port or (443 if scheme == "https" else 80),
        path=path,
    )


def _encode_name(name: str) -> bytes:
    """把域名编码成 DNS 报文中的 QNAME。"""
    normalized = (name or "").strip().rstrip(".")
    if not normalized:
        raise DohError("DoH 解析的主机名为空")

    encoded = bytearray()
    for label in normalized.split("."):
        if not label:
            raise DohError("DoH 解析的主机名格式不正确")
        try:
            raw = label.encode("ascii")
        except UnicodeEncodeError:
            try:
                raw = label.encode("idna")
            except UnicodeError as exc:
                raise DohError("DoH 解析的主机名无法编码") from exc
        if not 1 <= len(raw) <= 63:
            raise DohError("DoH 解析的主机名标签长度不合法")
        encoded.append(len(raw))
        encoded += raw
    encoded.append(0)
    if len(encoded) > 255:
        raise DohError("DoH 解析的主机名过长")
    return bytes(encoded)


def build_query(name: str, qtype: int, query_id: int | None = None) -> tuple[int, bytes]:
    """构造一条递归查询报文，返回 ``(报文 ID, 报文)``。"""
    if qtype not in QUERY_TYPES:
        raise DohError("不支持的查询类型")
    identifier = query_id if query_id is not None else secrets.randbelow(0x10000)
    header = struct.pack("!HHHHHH", identifier, DNS_FLAG_RD, 1, 0, 0, 0)
    question = _encode_name(name) + struct.pack("!HH", qtype, DNS_CLASS_IN)
    return identifier, header + question


def _skip_name(data: bytes, offset: int) -> int:
    """跳过 DNS 报文中的域名（支持压缩指针），返回下一个字段的偏移。"""
    while True:
        if offset >= len(data):
            raise DohError("DoH 响应格式不正确")
        length = data[offset]
        if length == 0:
            return offset + 1
        tag = length & DNS_NAME_POINTER_MASK
        if tag == DNS_NAME_POINTER_MASK:
            if offset + 1 >= len(data):
                raise DohError("DoH 响应格式不正确")
            return offset + 2
        if tag != 0:
            raise DohError("DoH 响应格式不正确")
        offset += 1 + length
        if offset > len(data):
            raise DohError("DoH 响应格式不正确")


def parse_response(data: bytes, query_id: int) -> tuple[int, list[tuple[int, str]]]:
    """解析 DoH 响应，返回 ``(rcode, [(记录类型, IP), ...])``。

    只提取 A / AAAA 的 RDATA（定长二进制，不涉及域名解压），其余记录直接跳过，
    因此不需要完整实现 DNS 名称还原。
    """
    if len(data) < DNS_HEADER_LENGTH:
        raise DohError("DoH 响应格式不正确")

    response_id, flags, question_count, answer_count, _, _ = struct.unpack(
        "!HHHHHH", data[:DNS_HEADER_LENGTH]
    )
    if response_id != query_id:
        raise DohError("DoH 响应的报文 ID 不匹配")
    if not flags & DNS_FLAG_QR:
        raise DohError("DoH 返回的不是响应报文")
    if flags & DNS_FLAG_TC:
        raise DohError("DoH 响应被截断")

    rcode = flags & DNS_RCODE_MASK
    offset = DNS_HEADER_LENGTH
    for _ in range(question_count):
        offset = _skip_name(data, offset) + 4
        if offset > len(data):
            raise DohError("DoH 响应格式不正确")

    answers: list[tuple[int, str]] = []
    for _ in range(answer_count):
        offset = _skip_name(data, offset)
        if offset + 10 > len(data):
            raise DohError("DoH 响应格式不正确")
        record_type, record_class, _ttl, rdlength = struct.unpack(
            "!HHIH", data[offset : offset + 10]
        )
        offset += 10
        if offset + rdlength > len(data):
            raise DohError("DoH 响应格式不正确")
        rdata = data[offset : offset + rdlength]
        offset += rdlength

        if record_class != DNS_CLASS_IN:
            continue
        if record_type == DNS_TYPE_A and rdlength == 4:
            answers.append((DNS_TYPE_A, str(ipaddress.IPv4Address(rdata))))
        elif record_type == DNS_TYPE_AAAA and rdlength == 16:
            answers.append((DNS_TYPE_AAAA, str(ipaddress.IPv6Address(rdata))))

    return rcode, answers


class DohResolver:
    """把 DoH 查询包装成 ``url_safety.Resolver``（``(host, port) -> list[str]``）。"""

    def __init__(self, config: DohConfig) -> None:
        self._config = config
        self._endpoint = parse_doh_url(config.url)
        if config.timeout <= 0:
            raise ValueError("DoH 超时必须为正数")
        if config.max_bytes <= 0:
            raise ValueError("DoH 响应大小上限必须为正数")
        self._context = ssl.create_default_context()
        self._fallback = config.fallback

    @property
    def endpoint(self) -> DohEndpoint:
        return self._endpoint

    def __call__(self, host: str, port: int) -> list[str]:
        try:
            return self._resolve(host)
        except DohError as exc:
            if self._fallback is None:
                raise
            # 只记录原因类型，不记录域名与 DoH 响应内容
            logger.warning("DoH 解析失败（%s），已回退到系统 DNS", exc.message)
            return self._fallback(host, port)

    def _resolve(self, host: str) -> list[str]:
        found: list[str] = []
        errors: list[DohError] = []
        for qtype in QUERY_TYPES:
            try:
                found.extend(self._query(host, qtype))
            except DohNoRecord:
                # 只有 AAAA 或只有 A 是常见情况，不作为失败
                continue
            except DohError as exc:
                errors.append(exc)

        if found:
            return sorted(set(found))
        if errors:
            raise errors[0]
        raise DohNoRecord("DoH 服务没有返回任何 A/AAAA 记录")

    def _connect(self) -> http.client.HTTPConnection:
        timeout = float(self._config.timeout)
        if self._endpoint.scheme == "https":
            return http.client.HTTPSConnection(
                self._endpoint.host,
                self._endpoint.port,
                timeout=timeout,
                context=self._context,
            )
        return http.client.HTTPConnection(
            self._endpoint.host, self._endpoint.port, timeout=timeout
        )

    def _query(self, host: str, qtype: int) -> list[str]:
        query_id, payload = build_query(host, qtype)
        connection = self._connect()
        try:
            connection.request(
                "POST",
                self._endpoint.path,
                body=payload,
                headers={
                    "Host": self._endpoint.host_header,
                    "Content-Type": "application/dns-message",
                    "Accept": "application/dns-message",
                    "Content-Length": str(len(payload)),
                    "User-Agent": "ProxyHub/0.1 (doh)",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            status = response.status
            data = response.read(self._config.max_bytes + 1)
        except (OSError, http.client.HTTPException) as exc:
            if isinstance(exc, socket.timeout):
                raise DohError("DoH 请求超时") from exc
            raise DohError(f"DoH 请求失败：{type(exc).__name__}") from exc
        finally:
            connection.close()

        if status != 200:
            raise DohError(f"DoH 服务返回 HTTP {status}")
        if len(data) > self._config.max_bytes:
            raise DohError("DoH 响应超出大小上限")

        rcode, answers = parse_response(data, query_id)
        if rcode == DNS_RCODE_NXDOMAIN:
            raise DohNoRecord("DoH 返回 NXDOMAIN")
        if rcode != DNS_RCODE_NOERROR:
            raise DohError(f"DoH 返回错误码 {rcode}")
        return [ip for record_type, ip in answers if record_type == qtype]


def build_resolver(settings: "Settings") -> Resolver:
    """按配置构造对外部域名的解析器。

    * 未启用 DoH 时返回系统 DNS 解析器，行为与之前完全一致。
    * 启用 DoH 但允许回退时，DoH 失败会退回系统 DNS；两条路径的 IP 都要过公网校验。
    """
    if not settings.doh_enabled:
        return default_resolver
    fallback = default_resolver if settings.doh_fallback_system_dns else None
    return DohResolver(
        DohConfig(
            url=settings.doh_url,
            timeout=float(settings.doh_timeout),
            max_bytes=int(settings.doh_max_bytes),
            fallback=fallback,
        )
    )
