"""节点与订阅的来源关系。"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models.mixins import utcnow


class NodeSubscription(Base):
    """一个节点可以由多个订阅提供，因此单独建表保存来源关系。

    节点本身不因某个订阅的刷新或删除而消失，除非它已经不再被任何订阅提供，
    且不是用户手动维护的节点。
    """

    __tablename__ = "node_subscriptions"
    __table_args__ = (UniqueConstraint("node_id", "subscription_id", name="uq_node_subscription"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    node_id: Mapped[int] = mapped_column(
        ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False, index=True
    )
    subscription_id: Mapped[int] = mapped_column(
        ForeignKey("subscriptions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    node: Mapped["Node"] = relationship(back_populates="subscription_links")
    subscription: Mapped["Subscription"] = relationship(back_populates="node_links")

    def __repr__(self) -> str:  # pragma: no cover - 仅用于调试
        return f"NodeSubscription(node_id={self.node_id!r}, subscription_id={self.subscription_id!r})"