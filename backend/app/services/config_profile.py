"""Mihomo 生成策略的默认值、持久化与读取。

当前只支持单用户、单份策略，因此把 JSON 存放在 ``app_meta`` 中，
不新增表，也不需要数据库迁移。策略本身不含凭据，节点 UUID / 密码仍由节点表加密保存。
"""

from __future__ import annotations

from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.models.app_meta import AppMeta
from app.schemas.config import (
    DEFAULT_INTERVAL,
    DEFAULT_MIXED_PORT,
    DEFAULT_TEST_URL,
    DEFAULT_TOLERANCE,
    GROUP_AUTO,
    GROUP_FALLBACK,
    GROUP_SELECT,
    ConfigProfile,
    ConfigProfilePreset,
    ProxyGroupSettings,
)
from app.services.errors import ConfigurationError

PROFILE_KEY = "mihomo_profile_v1"


def default_profile() -> ConfigProfile:
    """返回与第五阶段之前行为一致的安全默认策略。"""
    return ConfigProfile(
        mixed_port=DEFAULT_MIXED_PORT,
        allow_lan=False,
        auto_regenerate_on_refresh=False,
        mode="rule",
        log_level="info",
        ipv6=False,
        dns_enable=True,
        dns_nameservers=["223.5.5.5", "119.29.29.29"],
        dns_fallback=["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
        tun_enabled=False,
        tun_stack="mixed",
        groups=[
            ProxyGroupSettings(
                name=GROUP_SELECT,
                type="select",
                candidates="all",
                include_groups=[GROUP_AUTO],
                include_direct=True,
                url=DEFAULT_TEST_URL,
                interval=DEFAULT_INTERVAL,
                tolerance=DEFAULT_TOLERANCE,
            ),
            ProxyGroupSettings(
                name=GROUP_AUTO,
                type="url-test",
                candidates="all",
                url=DEFAULT_TEST_URL,
                interval=DEFAULT_INTERVAL,
                tolerance=DEFAULT_TOLERANCE,
            ),
            ProxyGroupSettings(
                name=GROUP_FALLBACK,
                type="select",
                candidates="none",
                include_groups=[GROUP_SELECT, GROUP_AUTO],
                include_direct=True,
            ),
        ],
        rules=[
            "GEOIP,LAN,DIRECT,no-resolve",
            "GEOIP,CN,DIRECT",
            f"MATCH,{GROUP_FALLBACK}",
        ],
    )


def profile_presets() -> list[ConfigProfilePreset]:
    """返回内置模板。模板只影响代理组与规则，不修改节点数据。"""
    return [
        ConfigProfilePreset(
            key="safe-default",
            name="安全默认",
            description="三个代理组 + 局域网/中国直连，适合大多数 Clash Verge 用户。",
            profile=default_profile(),
        ),
        ConfigProfilePreset(
            key="minimal",
            name="精简双组",
            description="仅保留“代理”和“自动选择”两个组，规则更少，便于手动维护。",
            profile=ConfigProfile(
                mixed_port=DEFAULT_MIXED_PORT,
                allow_lan=False,
                mode="rule",
                log_level="info",
                ipv6=False,
                dns_enable=True,
                dns_nameservers=["223.5.5.5", "119.29.29.29"],
                dns_fallback=["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
                tun_enabled=False,
                tun_stack="mixed",
                groups=[
                    ProxyGroupSettings(
                        name="代理",
                        type="select",
                        candidates="all",
                        include_groups=["自动选择"],
                        include_direct=True,
                        url=DEFAULT_TEST_URL,
                        interval=DEFAULT_INTERVAL,
                        tolerance=DEFAULT_TOLERANCE,
                    ),
                    ProxyGroupSettings(
                        name="自动选择",
                        type="url-test",
                        candidates="all",
                        url=DEFAULT_TEST_URL,
                        interval=DEFAULT_INTERVAL,
                        tolerance=DEFAULT_TOLERANCE,
                    ),
                ],
                rules=[
                    "GEOIP,LAN,DIRECT,no-resolve",
                    "GEOIP,CN,DIRECT",
                    "MATCH,代理",
                ],
            ),
        ),
    ]


def load_profile(db: Session) -> ConfigProfile:
    """读取当前策略；不存在时返回默认值，已保存内容损坏时 fail closed。"""
    row = db.get(AppMeta, PROFILE_KEY)
    if row is None:
        return default_profile()
    try:
        return ConfigProfile.model_validate_json(row.value)
    except (ValidationError, ValueError) as exc:
        raise ConfigurationError(
            "已保存的 Mihomo 生成策略无效，请恢复默认策略或重新保存后再生成"
        ) from exc


def save_profile(db: Session, profile: ConfigProfile) -> ConfigProfile:
    """保存策略；Pydantic 已在入口完成结构、代理组引用和规则校验。"""
    row = db.get(AppMeta, PROFILE_KEY)
    value = profile.model_dump_json()
    if row is None:
        db.add(AppMeta(key=PROFILE_KEY, value=value))
    else:
        row.value = value
    db.commit()
    return profile


def reset_profile(db: Session) -> ConfigProfile:
    """删除自定义策略并返回默认策略。"""
    row = db.get(AppMeta, PROFILE_KEY)
    if row is not None:
        db.delete(row)
        db.commit()
    return default_profile()


__all__ = [
    "PROFILE_KEY",
    "default_profile",
    "load_profile",
    "profile_presets",
    "reset_profile",
    "save_profile",
]
