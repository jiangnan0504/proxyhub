"""模型公共组件。"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime
from sqlalchemy.orm import Mapped, mapped_column


def utcnow() -> datetime:
    """统一的 UTC 时间，避免各处重复实现。"""
    return datetime.now(timezone.utc)


def as_utc(value: datetime | None) -> datetime | None:
    """把时间统一成带 UTC 时区的形式。

    SQLite 会丢弃时区信息，``DateTime(timezone=True)`` 读回来的是 **naive** 时间
    （内容仍是 UTC）。任何在 Python 侧与 :func:`utcnow` 比较的地方都必须先过一遍
    这个函数，否则会抛 ``TypeError: can't compare offset-naive and offset-aware``。
    SQL 侧的比较不需要它：绑定 aware 的 UTC 时间与库中的字符串格式完全一致。
    """
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


class TimestampMixin:
    """为模型提供创建时间与更新时间。"""

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )