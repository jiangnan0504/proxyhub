"""Mihomo 配置生成与保存的公共实现。

手动生成（``POST /config/generate``）和订阅刷新后的自动重新生成都走这里，
避免两套生成逻辑产生不一致。生成器本身只负责构造并校验 YAML；
只有生成与校验都成功后才由 :mod:`app.services.config_store` 原子替换文件，
因此任何失败都不会覆盖上一份可用配置。

互斥范围：
* 手动生成与自动生成共用 :func:`app.services.refresh_lock.mihomo_generate_lock`；
* 与订阅刷新锁一样，该锁只覆盖当前后端进程（部署限制见 README）。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.core.config import Settings
from app.core.redaction import redact_text, safe_error_message
from app.models.node import Node
from app.models.node_subscription import NodeSubscription
from app.schemas.config import ConfigProfile
from app.services import config_profile, config_store, mihomo_generator
from app.services.errors import ConflictError
from app.services.refresh_lock import mihomo_generate_lock

if TYPE_CHECKING:
    from app.services.subscription_service import RefreshOutcome

logger = logging.getLogger(__name__)

# 只有真正刷新出节点的成功 / 部分成功才触发自动生成。
AUTO_REGENERATE_STATUSES = frozenset({"success", "partial"})
REGENERATION_MESSAGE_LIMIT = 200

STATUS_DISABLED = "disabled"
STATUS_SKIPPED = "skipped"
STATUS_GENERATED = "generated"
STATUS_FAILED = "failed"


@dataclass(frozen=True)
class SavedConfig:
    """一次成功生成并写盘后的结果。"""

    path: Path
    generated_at: datetime
    node_count: int
    checksum: str
    yaml_text: str
    proxy_names: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def size_bytes(self) -> int:
        return self.path.stat().st_size


@dataclass(frozen=True)
class RegenerationOutcome:
    """订阅刷新后自动生成配置的结果（不影响刷新本身的成败）。"""

    status: str
    message: str
    node_count: int = 0
    checksum: str | None = None
    generated_at: datetime | None = None

    @property
    def applied(self) -> bool:
        """是否值得追加到刷新结果 / 任务日志中。"""
        return self.status != STATUS_DISABLED


def load_nodes(db: Session) -> tuple[list[Node], dict[int, list[str]]]:
    """取全部节点及来源订阅名称；是否纳入配置由生成器决定。"""
    nodes = list(
        db.scalars(
            select(Node)
            .options(
                selectinload(Node.subscription_links).selectinload(
                    NodeSubscription.subscription
                )
            )
            .order_by(Node.id)
        )
    )
    names_by_node: dict[int, list[str]] = {}
    for node in nodes:
        names_by_node[node.id] = [
            link.subscription.name
            for link in node.subscription_links
            if link.subscription is not None
        ]
    return nodes, names_by_node


def _generate_and_save_locked(
    db: Session,
    settings: Settings,
    profile: ConfigProfile,
) -> SavedConfig:
    nodes, names_by_node = load_nodes(db)
    result = mihomo_generator.generate_config(
        nodes,
        profile=profile,
        subscription_names_by_node=names_by_node,
    )
    path = config_store.save_config(settings, result.yaml_text)
    return SavedConfig(
        path=path,
        generated_at=datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc),
        node_count=result.node_count,
        checksum=result.checksum,
        yaml_text=result.yaml_text,
        proxy_names=result.proxy_names,
        warnings=result.warnings,
    )


def generate_and_save(
    db: Session,
    settings: Settings,
    *,
    profile: ConfigProfile | None = None,
) -> SavedConfig:
    """生成、校验并原子保存配置。

    拿不到生成锁时抛出 :class:`app.services.errors.ConflictError`（HTTP 409），
    由调用方决定是返回冲突还是跳过本次自动生成。
    """
    active_profile = profile or config_profile.load_profile(db)
    with mihomo_generate_lock():
        return _generate_and_save_locked(db, settings, active_profile)


def regenerate_after_refresh(
    db: Session,
    settings: Settings,
    outcome: RefreshOutcome,
) -> RegenerationOutcome:
    """订阅刷新成功后按已保存策略重新生成配置。

    本函数**不会**让刷新失败：所有异常都会转换成带脱敏摘要的结果。
    刷新失败、有效空订阅或没有产生节点时不触碰磁盘上的配置。
    """
    try:
        profile = config_profile.load_profile(db)
    except Exception as exc:  # noqa: BLE001 - 自动生成失败不能影响刷新结果
        logger.warning("读取 Mihomo 生成策略失败，跳过自动生成：%s", safe_error_message(exc))
        return RegenerationOutcome(
            status=STATUS_FAILED,
            message="配置生成失败：生成策略无效，已保留上一份配置",
        )

    if not profile.auto_regenerate_on_refresh:
        return RegenerationOutcome(status=STATUS_DISABLED, message="自动重新生成已关闭")

    if outcome.status not in AUTO_REGENERATE_STATUSES or outcome.node_count <= 0:
        return RegenerationOutcome(
            status=STATUS_SKIPPED,
            message="本次刷新未成功或没有产生节点，未重新生成配置",
        )

    try:
        saved = generate_and_save(db, settings, profile=profile)
    except ConflictError:
        return RegenerationOutcome(
            status=STATUS_SKIPPED,
            message="配置正在生成中，本次未重新生成",
        )
    except Exception as exc:  # noqa: BLE001 - 失败时保留上一份配置
        reason = redact_text(safe_error_message(exc))[:REGENERATION_MESSAGE_LIMIT]
        logger.warning("订阅刷新后自动生成配置失败：%s", reason)
        return RegenerationOutcome(
            status=STATUS_FAILED,
            message=f"配置生成失败：{reason}，已保留上一份配置",
        )

    logger.info(
        "订阅刷新后已自动生成配置：节点数=%s 校验和=%s",
        saved.node_count,
        saved.checksum[:12],
    )
    return RegenerationOutcome(
        status=STATUS_GENERATED,
        message=f"配置已重新生成：{saved.node_count} 个节点",
        node_count=saved.node_count,
        checksum=saved.checksum,
        generated_at=saved.generated_at,
    )


__all__ = [
    "AUTO_REGENERATE_STATUSES",
    "RegenerationOutcome",
    "SavedConfig",
    "STATUS_DISABLED",
    "STATUS_FAILED",
    "STATUS_GENERATED",
    "STATUS_SKIPPED",
    "generate_and_save",
    "load_nodes",
    "regenerate_after_refresh",
]
