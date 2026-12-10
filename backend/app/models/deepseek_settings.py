"""DeepSeek API 运行期配置。

单例表（``id=1``）。API Key 使用 :class:`~app.db.types.EncryptedText` 加密落库，
接口只返回是否已配置及来源，不会回显明文。数据库没有记录时回退到环境变量。
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.types import EncryptedText
from app.models.mixins import TimestampMixin


class DeepSeekSettings(Base, TimestampMixin):
    """单例 DeepSeek 配置。"""

    __tablename__ = "deepseek_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    api_key: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)
    base_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    timeout: Mapped[float | None] = mapped_column(Float, nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    def __repr__(self) -> str:  # pragma: no cover - 调试输出不含凭据
        return f"DeepSeekSettings(id={self.id!r}, key_configured={bool(self.api_key)})"
