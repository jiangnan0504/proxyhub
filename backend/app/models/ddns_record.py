"""DDNS 记录模型（第四阶段 D）。

一条记录描述"把某个 A 记录同步到当前公网 IPv4"。

设计要点：
* ``domain`` / ``provider`` / ``record_type`` 是业务唯一键：同一域名不能被两条记录
  同时维护，避免两个任务互相覆盖。旧记录被删除后才能重新添加。
* ``probe_url`` 可能带有探测服务的访问令牌，因此使用 :class:`EncryptedText` 加密落库；
  ``provider_config`` 预留给真实 DNS 适配器的 AccessKey / API Token，同样加密。
* ``ip_source`` 只有两种：``manual``（手工固定 IPv4）与 ``probe``（从受控 HTTP 探测地址读取）。
* 计划时间与最近执行结果都落库，因此应用重启后能恢复调度并保留可见状态。
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from sqlalchemy import Boolean, DateTime, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.types import EncryptedJSON, EncryptedText
from app.models.mixins import TimestampMixin


class DdnsIpSource(str, Enum):
    """公网地址来源。"""

    manual = "manual"
    probe = "probe"


class DdnsSyncStatus(str, Enum):
    """最近一次同步结果。

    ``unchanged`` 表示探测到的地址与上次一致，因此没有调用 provider；
    它与 ``success``（确实提交了更新）区分开，便于前端展示
    "无需更新" 与 "已更新"。
    """

    never = "never"
    success = "success"
    unchanged = "unchanged"
    failed = "failed"


class DdnsRecord(Base, TimestampMixin):
    """一条 DDNS 记录。"""

    __tablename__ = "ddns_records"
    __table_args__ = (
        UniqueConstraint(
            "provider", "domain", "record_type", name="uq_ddns_records_provider_domain_type"
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    name: Mapped[str] = mapped_column(String(128), nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    # 本阶段只支持 A 记录；保留字段是为了后续扩展 AAAA 时不需要重建表
    record_type: Mapped[str] = mapped_column(String(8), nullable=False, default="A")
    ttl: Mapped[int] = mapped_column(Integer, nullable=False, default=600)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)

    ip_source: Mapped[str] = mapped_column(
        String(16), nullable=False, default=DdnsIpSource.manual.value
    )
    manual_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    probe_url: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)

    # 真实适配器需要的凭据（AccessKey / API Token 等）；mock 适配器忽略它
    provider_config: Mapped[dict] = mapped_column(EncryptedJSON, nullable=False, default=dict)

    # 自动同步计划
    auto_sync_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    sync_interval_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    next_sync_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )

    # 最近一次同步结果（只保存地址与脱敏摘要，不保存凭据）
    last_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=DdnsSyncStatus.never.value, index=True
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)

    def __repr__(self) -> str:  # pragma: no cover - 仅用于调试，不含凭据
        return (
            f"DdnsRecord(id={self.id!r}, provider={self.provider!r}, "
            f"domain={self.domain!r})"
        )