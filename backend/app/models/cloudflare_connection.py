"""Cloudflare 连接配置与操作审计模型。

当前只服务单个 Zone（名称由管理员在页面配置）的 A 记录批量管理：

* ``cloudflare_connections`` 是单例表（``id=1``），保存加密后的 API Token、
  解析出的 Zone ID 与最近一次校验状态；
* ``cloudflare_operations`` 记录每次预览/执行的结果与修改前后的快照，便于追溯。

Token 使用 :class:`~app.db.types.EncryptedText` 加密落库，接口只返回"是否已配置"，
永远不会回显明文。审计表不保存 Token，也不保存请求头。
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.types import EncryptedText
from app.models.mixins import TimestampMixin


class CloudflareConnection(Base, TimestampMixin):
    """单例 Cloudflare 连接配置。"""

    __tablename__ = "cloudflare_connections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    zone_name: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    zone_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    api_token: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    def __repr__(self) -> str:  # pragma: no cover - 调试输出不含凭据
        return (
            f"CloudflareConnection(id={self.id!r}, zone_name={self.zone_name!r}, "
            f"token_configured={bool(self.api_token)})"
        )


class CloudflareOperation(Base):
    """一次预览或批量修改的审计记录。"""

    __tablename__ = "cloudflare_operations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    action: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    zone_name: Mapped[str] = mapped_column(String(255), nullable=False)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    success_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    details: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    def __repr__(self) -> str:  # pragma: no cover - 调试输出
        return (
            f"CloudflareOperation(id={self.id!r}, action={self.action!r}, "
            f"status={self.status!r})"
        )
