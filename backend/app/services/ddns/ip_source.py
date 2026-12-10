"""公网 IPv4 解析（第四阶段 D）。

两种来源：
* ``manual``：用户直接填写，创建/编辑时就做格式校验；
* ``probe``：由服务端请求一个受控的 HTTP 探测地址，并从响应体解析 IPv4。

探测请求复用第二阶段的 :class:`app.services.subscription_fetcher.SubscriptionFetcher`，
因此自动继承：

* 仅允许 http/https、禁止 URL 内嵌用户名密码；
* DNS 解析后逐个 IP 校验，拒绝环回/私有/链路本地/保留地址与云元数据地址；
* 每次重定向都重新校验目标；
* 连接/读取超时、单次请求总时长预算与响应体大小上限。

本模块不会连接任何 DNS 服务商 API；``probe`` 只是读取一个返回 IP 的网页。
"""

from __future__ import annotations

import ipaddress
import json
from functools import lru_cache
from typing import Any

from app.core.config import Settings, get_settings
from app.services.doh_resolver import build_resolver
from app.services.errors import ServiceError
from app.services.subscription_fetcher import (
    FetchError,
    FetchOptions,
    SubscriptionFetcher,
)

MAX_PROBE_BODY_CHARS = 4096


class DdnsIpProbeError(ServiceError):
    """公网地址探测失败。"""

    status_code = 502
    code = "ddns_probe_error"


def normalize_ipv4(value: str) -> str:
    """把字符串规范化为点分 IPv4；非法时抛 ``ValueError``。

    只接受 IPv4：本阶段只维护 A 记录，避免把 IPv6 写进 A 记录。
    """
    text = (value or "").strip()
    if not text:
        raise ValueError("IPv4 地址不能为空")
    address = ipaddress.ip_address(text)
    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError("只支持 IPv4 地址（本阶段只维护 A 记录）")
    return str(address)


def parse_probe_body(body: str) -> str:
    """从探测响应中提取 IPv4。

    支持三种常见形式：
    * 纯文本：``203.0.113.10``；
    * 带换行/空白的文本：取第一个 token；
    * JSON：``{"ip": "203.0.113.10"}``（也接受 ``address`` / ``query``）。
    """
    text = (body or "").strip()
    if not text:
        raise DdnsIpProbeError("公网地址探测返回了空响应")
    if len(text) > MAX_PROBE_BODY_CHARS:
        raise DdnsIpProbeError("公网地址探测响应过大")

    if text.startswith("{"):
        try:
            payload: Any = json.loads(text)
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            for key in ("ip", "address", "query"):
                value = payload.get(key)
                if isinstance(value, str):
                    try:
                        return normalize_ipv4(value)
                    except ValueError as exc:
                        raise DdnsIpProbeError(f"公网地址探测返回了无效地址：{exc}") from exc

    token = text.split()[0].strip('",')
    try:
        return normalize_ipv4(token)
    except ValueError:
        raise DdnsIpProbeError("公网地址探测的响应不是有效的 IPv4 地址") from None


class PublicIpResolver:
    """通过受控 HTTP 探测地址解析当前公网 IPv4。"""

    def __init__(self, fetcher: SubscriptionFetcher) -> None:
        self._fetcher = fetcher

    def resolve(self, probe_url: str) -> str:
        if not probe_url or not probe_url.strip():
            raise DdnsIpProbeError("该记录使用探测模式，但未配置探测地址")
        try:
            result = self._fetcher.fetch(probe_url.strip())
        except FetchError as exc:
            # FetchError 的消息本身不含完整 URL，可安全展示。
            raise DdnsIpProbeError(f"公网地址探测失败：{exc.message}") from exc
        except ServiceError:
            raise
        except Exception as exc:  # noqa: BLE001 - 统一转成可读的探测失败
            raise DdnsIpProbeError(f"公网地址探测失败：{type(exc).__name__}") from exc
        return parse_probe_body(result.content)


def build_probe_fetcher(settings: Settings) -> SubscriptionFetcher:
    """构造探测专用的抓取器：沿用 SSRF 防护，但使用更小的响应上限与超时。"""
    options = FetchOptions.from_settings(settings)
    options = FetchOptions(
        connect_timeout=min(options.connect_timeout, float(settings.ddns_probe_timeout)),
        read_timeout=min(options.read_timeout, float(settings.ddns_probe_timeout)),
        total_timeout=float(settings.ddns_probe_timeout),
        max_bytes=int(settings.ddns_probe_max_bytes),
        max_redirects=options.max_redirects,
        user_agent=options.user_agent,
    )
    return SubscriptionFetcher(options, resolver=build_resolver(settings))


@lru_cache
def get_ddns_probe_resolver() -> PublicIpResolver:
    """进程内共享的探测器（FastAPI 依赖与调度器共用）。"""
    return PublicIpResolver(build_probe_fetcher(get_settings()))


def reset_ddns_probe_resolver_cache() -> None:
    get_ddns_probe_resolver.cache_clear()


__all__ = [
    "DdnsIpProbeError",
    "PublicIpResolver",
    "build_probe_fetcher",
    "get_ddns_probe_resolver",
    "normalize_ipv4",
    "parse_probe_body",
    "reset_ddns_probe_resolver_cache",
]
