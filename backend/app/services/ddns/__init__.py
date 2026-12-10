"""DDNS provider 与公网地址解析（第四阶段 D）。

当前只提供 provider 接口与本地 mock，不包含真实 DNS 适配器。
"""

from app.services.ddns.base import (
    DdnsProvider,
    DdnsProviderError,
    DdnsUpdateResult,
    ProviderDescriptor,
)
from app.services.ddns.ip_source import (
    DdnsIpProbeError,
    PublicIpResolver,
    get_ddns_probe_resolver,
    normalize_ipv4,
    parse_probe_body,
)
from app.services.ddns.registry import get_provider, is_known_provider, known_provider_slugs, list_providers

__all__ = [
    "DdnsIpProbeError",
    "DdnsProvider",
    "DdnsProviderError",
    "DdnsUpdateResult",
    "ProviderDescriptor",
    "PublicIpResolver",
    "get_ddns_probe_resolver",
    "get_provider",
    "is_known_provider",
    "known_provider_slugs",
    "list_providers",
    "normalize_ipv4",
    "parse_probe_body",
]