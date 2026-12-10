"""运行期系统设置。

当前保存 DoH 开关、地址与失败回退策略。行不存在时使用环境变量默认值；
管理员在系统设置页保存后写入本表，并立即应用到当前进程。
"""

from __future__ import annotations

from sqlalchemy import Boolean, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.models.mixins import TimestampMixin


class SystemSettings(Base, TimestampMixin):
    """单例运行期设置（``id=1``）。"""

    __tablename__ = "system_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    doh_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    doh_url: Mapped[str] = mapped_column(String(512), nullable=False)
    doh_fallback_system_dns: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )
