"""机场订阅模型。"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.types import EncryptedText
from app.models.mixins import TimestampMixin

if TYPE_CHECKING:
    from app.models.node_subscription import NodeSubscription


class RefreshStatus(str, Enum):
    """订阅最近一次刷新结果。

    ``empty`` 用于"内容格式可识别、确实没有节点"的情况（例如机场临时下线全部节点），
    与 ``failed``（无法识别/解析失败）明确区分：两者都不会删除已有节点，
    但前端展示与后续处理不同。
    """

    never = "never"
    success = "success"
    partial = "partial"
    empty = "empty"
    failed = "failed"


class Subscription(Base, TimestampMixin):
    """机场订阅。

    ``url`` 通常包含机场的访问令牌，属于敏感信息，处理方式分三层：

    1. **静态加密**：以密文形式落库（:class:`app.db.types.EncryptedText`），
       数据库文件被拷走也无法直接读出订阅地址与令牌。
    2. **脱敏展示**：接口默认只返回脱敏地址，日志中也不会输出完整地址。
    3. **显式查看**：只有经认证的管理员主动调用专用接口才会拿到完整地址。

    自动刷新计划（``auto_refresh_enabled`` / ``auto_refresh_interval_minutes`` /
    ``next_refresh_at``）保存在数据库里而不是内存中：调度器重启后据此恢复，
    并通过对 ``next_refresh_at`` 的条件更新"认领"到期任务，避免重复执行。
    """

    __tablename__ = "subscriptions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    url: Mapped[str] = mapped_column(EncryptedText, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)

    # ---- 自动刷新计划（第四阶段 B）----
    # 计划状态必须落库：调度器据此在应用重启后恢复运行，
    # 也用于"认领"某一次到期任务，避免重复执行。
    auto_refresh_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # 自动刷新周期（分钟）；未启用自动刷新时为 None
    auto_refresh_interval_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # 下一次计划刷新时间；为空表示不需要自动刷新
    next_refresh_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )

    last_refresh_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_refresh_status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=RefreshStatus.never.value, index=True
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    node_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    last_added: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_updated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_removed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_duplicate: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_failed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    node_links: Mapped[list["NodeSubscription"]] = relationship(
        back_populates="subscription",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    def __repr__(self) -> str:  # pragma: no cover - 仅用于调试，不含订阅地址
        return f"Subscription(id={self.id!r}, name={self.name!r})"