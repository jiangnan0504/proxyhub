"""管理员账户模型。

单实例只允许一个管理员（``id=1``）。密码使用 scrypt 哈希保存，
``credential_version`` 在用户名或密码变更时递增，用于让旧令牌立即失效。
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.mixins import TimestampMixin


class AdminUser(Base, TimestampMixin):
    """唯一管理员账户。"""

    __tablename__ = "admin_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    credential_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    last_login_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    def __repr__(self) -> str:  # pragma: no cover - 调试输出不含哈希
        return f"AdminUser(id={self.id!r}, username={self.username!r})"
