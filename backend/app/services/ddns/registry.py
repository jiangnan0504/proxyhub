"""provider 注册表（第四阶段 D）。

当前只注册本地 mock。新增真实适配器时在这里注册，并保持"未知 provider 一律拒绝"
的 fail-closed 行为。
"""

from __future__ import annotations

from app.services.ddns.base import DdnsProvider, ProviderDescriptor
from app.services.ddns.mock import MockDdnsProvider
from app.services.errors import ValidationError

_PROVIDER_TYPES: dict[str, type[DdnsProvider]] = {
    MockDdnsProvider.SLUG: MockDdnsProvider,
}


def known_provider_slugs() -> tuple[str, ...]:
    return tuple(sorted(_PROVIDER_TYPES))


def list_providers() -> list[ProviderDescriptor]:
    """列出全部 provider 的公开描述。"""
    return [provider_type().descriptor for provider_type in _PROVIDER_TYPES.values()]


def get_provider(slug: str) -> DdnsProvider:
    """按 slug 实例化 provider；未知 slug 直接拒绝。"""
    provider_type = _PROVIDER_TYPES.get((slug or "").strip().lower())
    if provider_type is None:
        supported = "、".join(known_provider_slugs()) or "无"
        raise ValidationError(f"不支持的 DDNS provider：{slug!r}（当前支持：{supported}）")
    return provider_type()


def is_known_provider(slug: str) -> bool:
    return (slug or "").strip().lower() in _PROVIDER_TYPES


__all__ = ["get_provider", "is_known_provider", "known_provider_slugs", "list_providers"]