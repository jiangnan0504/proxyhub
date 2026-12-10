"""安全获取订阅内容。

关键点：
* 只允许 http/https，超时与响应大小都有上限。
* 通过 app.services.url_safety 校验目标：DNS 解析后逐个 IP 判断是否公网地址。
* 真正发起连接时使用校验通过的 IP，不再二次解析，避免 DNS rebinding。
* 重定向手动处理，每一跳都重新做完整校验。
* 除了单次操作超时，还有"整次抓取的总时长预算"：连接、TLS 握手、响应头、
  响应体读取都受同一个截止时间约束，慢速持续发送不会无限占用线程。
* 日志与错误信息都不包含订阅地址、响应内容。
"""

from __future__ import annotations

import http.client
import logging
import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from functools import lru_cache
from urllib.parse import urljoin

from app.core.config import Settings, get_settings
from app.core.redaction import mask_url, safe_error_message
from app.services.doh_resolver import build_resolver
from app.services.url_safety import ResolvedTarget, UnsafeUrlError, default_resolver, validate_public_url

logger = logging.getLogger(__name__)

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
SUCCESS_STATUSES = frozenset({200, 206})
READ_CHUNK_SIZE = 64 * 1024

DEFAULT_PORTS = {"http": 80, "https": 443}
TOTAL_TIMEOUT_MESSAGE = "订阅抓取超出总时长上限"


class FetchError(Exception):
    """抓取失败，``code`` 便于前端区分原因。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class FetchOptions:
    """抓取参数。

    ``deadline`` 不是配置项，而是运行期由 :meth:`SubscriptionFetcher.fetch` 注入的
    整体截止时间（``time.monotonic()`` 口径），用于让多次重定向共享同一个总预算。
    """

    connect_timeout: float = 10.0
    read_timeout: float = 15.0
    total_timeout: float = 30.0
    max_bytes: int = 5 * 1024 * 1024
    max_redirects: int = 3
    user_agent: str = "v2rayN/6.0"
    deadline: float | None = None

    @classmethod
    def from_settings(cls, settings: Settings) -> "FetchOptions":
        return cls(
            connect_timeout=settings.subscription_connect_timeout,
            read_timeout=settings.subscription_read_timeout,
            total_timeout=settings.subscription_total_timeout,
            max_bytes=settings.subscription_max_bytes,
            max_redirects=settings.subscription_max_redirects,
            user_agent=settings.subscription_user_agent,
        )


@dataclass
class RawResponse:
    """传输层返回的原始响应（已受大小限制）。"""

    status: int
    headers: dict[str, str]
    body: bytes
    truncated: bool = False


@dataclass
class FetchResult:
    """抓取结果。``masked_url`` 是脱敏后的最终地址，可安全记录。"""

    content: str
    status_code: int
    content_type: str
    masked_url: str
    redirects: int
    bytes_read: int


Transport = Callable[[ResolvedTarget, FetchOptions], RawResponse]


def resolve_deadline(options: FetchOptions) -> float:
    """返回本次抓取的截止时间（单调时钟）。"""
    if options.deadline is not None:
        return options.deadline
    return time.monotonic() + max(options.total_timeout, 0.0)


def _remaining_timeout(operation_timeout: float, deadline: float) -> float:
    """取"单次操作超时"与"剩余总预算"的较小值。

    这样阻塞中的 socket 操作也不会超过总预算；预算耗尽时立即失败。
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise FetchError("timeout", TOTAL_TIMEOUT_MESSAGE)
    return max(min(operation_timeout, remaining), 0.05)


def _host_header(target: ResolvedTarget) -> str:
    """Host 头：非默认端口要带端口，IPv6 字面量要加方括号。"""
    host = f"[{target.host}]" if ":" in target.host else target.host
    if target.port == DEFAULT_PORTS.get(target.scheme):
        return host
    return f"{host}:{target.port}"


class _SocketPreservingResponse(http.client.HTTPResponse):
    """延迟到传输层 finally 再关闭 socket。

    ``http.client`` 在响应头包含 ``Connection: close`` 时，会在
    ``getresponse()`` 内提前关闭连接对象。响应体仍然通过同一个 socket
    读取，而本传输层还要在读取循环中收紧超时，因此不能让它提前关闭。
    """

    def begin(self) -> None:
        super().begin()
        self.will_close = False


class _PinnedConnectionMixin:
    """让 http.client 使用已校验 IP 建连，同时保留原域名用于 Host/SNI。"""

    _resolved_ip: str

    def _create_pinned_connection(
        self,
        address: tuple[str, int],
        timeout: float,
        source_address: tuple[str, int] | None = None,
    ) -> socket.socket:
        del address
        return socket.create_connection(
            (self._resolved_ip, self.port),
            timeout=timeout,
            source_address=source_address,
        )


class _PinnedHTTPConnection(_PinnedConnectionMixin, http.client.HTTPConnection):
    response_class = _SocketPreservingResponse

    def __init__(self, host: str, port: int, resolved_ip: str, *, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._resolved_ip = resolved_ip
        self._create_connection = self._create_pinned_connection  # type: ignore[assignment]


class _PinnedHTTPSConnection(_PinnedConnectionMixin, http.client.HTTPSConnection):
    response_class = _SocketPreservingResponse

    def __init__(
        self,
        host: str,
        port: int,
        resolved_ip: str,
        *,
        context: ssl.SSLContext,
        timeout: float,
    ) -> None:
        super().__init__(host, port, context=context, timeout=timeout)
        self._resolved_ip = resolved_ip
        self._create_connection = self._create_pinned_connection  # type: ignore[assignment]


def default_transport(target: ResolvedTarget, options: FetchOptions) -> RawResponse:
    """使用校验通过的 IP 建立连接并读取响应。"""
    ip = target.resolved_ips[0]
    deadline = resolve_deadline(options)
    connection: http.client.HTTPConnection | None = None
    try:
        connect_timeout = _remaining_timeout(options.connect_timeout, deadline)
        if target.scheme == "https":
            connection = _PinnedHTTPSConnection(
                target.host,
                target.port,
                ip,
                context=ssl.create_default_context(),
                timeout=connect_timeout,
            )
        else:
            connection = _PinnedHTTPConnection(
                target.host,
                target.port,
                ip,
                timeout=connect_timeout,
            )

        connection.connect()
        if connection.sock is None:
            raise OSError("订阅服务器连接未建立")
        connection.sock.settimeout(_remaining_timeout(options.read_timeout, deadline))
        connection.request(
            "GET",
            target.request_target,
            headers={
                "Host": _host_header(target),
                "User-Agent": options.user_agent,
                "Accept": "text/plain, */*",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        connection.sock.settimeout(_remaining_timeout(options.read_timeout, deadline))
        response = connection.getresponse()
        body, truncated = _read_limited(
            response,
            options.max_bytes,
            sock=connection.sock,
            read_timeout=options.read_timeout,
            deadline=deadline,
        )
        headers = {key.lower(): value for key, value in response.getheaders()}
        return RawResponse(status=response.status, headers=headers, body=body, truncated=truncated)
    finally:
        if connection is not None:
            connection.close()


def _read_limited(
    response: http.client.HTTPResponse,
    limit: int,
    *,
    sock: socket.socket | None = None,
    read_timeout: float | None = None,
    deadline: float | None = None,
) -> tuple[bytes, bool]:
    """按上限增量读取响应体，超出时立即停止。

    两点保证"慢速持续发送"不会无限占用线程：
    * 使用 ``read1``（单次底层读取即返回），不会因为等满一个缓冲区而长时间阻塞；
    * 每次读取前把 socket 超时收紧到"剩余总预算"以内，预算耗尽立刻失败。
    """
    read_once = getattr(response, "read1", None) or response.read
    chunks: list[bytes] = []
    remaining = limit + 1
    while remaining > 0:
        if sock is not None and deadline is not None:
            sock.settimeout(_remaining_timeout(read_timeout or 0.0, deadline))
        chunk = read_once(min(READ_CHUNK_SIZE, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)

    body = b"".join(chunks)
    if len(body) > limit:
        return body[:limit], True
    return body, False


def _decode_body(body: bytes, content_type: str) -> str:
    charset = ""
    for part in content_type.split(";")[1:]:
        key, _, value = part.partition("=")
        if key.strip().lower() == "charset":
            charset = value.strip().strip('"')
            break

    for encoding in (charset, "utf-8-sig", "utf-8"):
        if not encoding:
            continue
        try:
            return body.decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
    return body.decode("utf-8", errors="replace")


class SubscriptionFetcher:
    """订阅内容抓取器。"""

    def __init__(
        self,
        options: FetchOptions | None = None,
        resolver: Callable[[str, int], list[str]] | None = None,
        transport: Transport | None = None,
    ) -> None:
        self.options = options or FetchOptions()
        self.resolver = resolver or default_resolver
        self.transport = transport or default_transport

    def _request(self, target: ResolvedTarget, options: FetchOptions | None = None) -> RawResponse:
        """执行一次请求，并把传输层异常统一翻译为 FetchError。"""
        try:
            return self.transport(target, options or self.options)
        except FetchError:
            raise
        except socket.timeout as exc:
            raise FetchError("timeout", "连接订阅服务器超时") from exc
        except ssl.SSLError as exc:
            raise FetchError("tls", "TLS 握手失败") from exc
        except socket.gaierror as exc:
            raise FetchError("dns", "订阅服务器域名解析失败") from exc
        except OSError as exc:
            raise FetchError("network", f"网络错误：{safe_error_message(exc)}") from exc

    def fetch(self, url: str) -> FetchResult:
        """抓取订阅内容；失败时抛出 FetchError。"""
        current_url = url
        redirects = 0
        # 所有重定向跳共享同一个总时长预算
        hop_options = replace(self.options, deadline=resolve_deadline(self.options))

        while True:
            try:
                target = validate_public_url(current_url, resolver=self.resolver)
            except UnsafeUrlError as exc:
                raise FetchError("blocked", exc.message) from exc

            response = self._request(target, hop_options)

            if response.status in REDIRECT_STATUSES:
                if redirects >= self.options.max_redirects:
                    raise FetchError("redirect", "重定向次数超出上限")
                location = (response.headers.get("location") or "").strip()
                if not location:
                    raise FetchError("redirect", "重定向响应缺少 Location")
                redirects += 1
                current_url = urljoin(current_url, location)
                logger.info("订阅请求发生重定向（第 %s 次）", redirects)
                continue

            if response.status not in SUCCESS_STATUSES:
                raise FetchError("http_status", f"订阅服务器返回 HTTP {response.status}")

            if response.truncated:
                raise FetchError("too_large", "订阅响应超出大小上限")

            content_type = response.headers.get("content-type", "")
            content = _decode_body(response.body, content_type)
            return FetchResult(
                content=content,
                status_code=response.status,
                content_type=content_type,
                masked_url=mask_url(target.url),
                redirects=redirects,
                bytes_read=len(response.body),
            )


@lru_cache
def get_subscription_fetcher() -> SubscriptionFetcher:
    """进程内共享的抓取器（FastAPI 依赖使用）。"""
    settings = get_settings()
    return SubscriptionFetcher(
        FetchOptions.from_settings(settings),
        # 未启用 DoH 时 build_resolver 返回系统 DNS 解析器（行为与之前一致）
        resolver=build_resolver(settings),
    )


def reset_subscription_fetcher_cache() -> None:
    get_subscription_fetcher.cache_clear()
