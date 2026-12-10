"""DDNS provider 抽象（第四阶段 D）。

本阶段**只实现 provider 接口与一个本地 mock**，不包含任何真实 DNS 适配器，
因此不会连接 Cloudflare、阿里云 DNS 或任何真实服务。

真实适配器后续接入时只需要：

1. 继承 :class:`DdnsProvider` 并实现 ``update_a_record``；
2. 在 :mod:`app.services.ddns.registry` 中注册；
3. 把凭据放进 ``provider_config``（该列已加密存储）。

约束：
* provider 不负责决定"IP 是否变化"，也不读写数据库；它只接收最终要写入的地址。
* provider 抛出的异常必须被包装成 :class:`DdnsProviderError`，
  由服务层统一转成失败状态并写入脱敏摘要。
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from app.services.errors import ServiceError


class DdnsProviderError(ServiceError):
    """provider 调用失败（凭据错误、上游拒绝、网络错误等）。"""

    status_code = 502
    code = "ddns_provider_error"


@dataclass(frozen=True)
class ProviderDescriptor:
    """provider 的公开描述；不包含任何凭据。"""

    slug: str
    display_name: str
    summary: str
    requires_credentials: bool
    real_network: bool
    record_types: tuple[str, ...] = ("A",)


@dataclass(frozen=True)
class DdnsUpdateResult:
    """一次 A 记录更新的结果。"""

    changed: bool
    message: str


class DdnsProvider(ABC):
    """DDNS provider 接口。"""

    @property
    @abstractmethod
    def descriptor(self) -> ProviderDescriptor:
        """返回 provider 的公开描述。"""

    @abstractmethod
    def update_a_record(
        self,
        *,
        domain: str,
        ip: str,
        ttl: int,
        config: dict[str, Any],
    ) -> DdnsUpdateResult:
        """把 ``domain`` 的 A 记录设置为 ``ip``。

        ``config`` 是数据库中已解密的 provider 配置（可能为空字典）。
        """


__all__ = [
    "DdnsProvider",
    "DdnsProviderError",
    "DdnsUpdateResult",
    "ProviderDescriptor",
]