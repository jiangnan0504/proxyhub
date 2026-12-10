"""VPS、面板、证书与运维操作模型。

四张表构成一条链路::

    vps_servers ──< vps_panels ──< vps_certificates
          └────────< vps_operations

凭据处理沿用项目既有约定：

* SSH 密码/私钥、面板密码使用 :class:`~app.db.types.EncryptedText` 加密落库；
* 接口只返回“是否已配置”，永远不回显明文；
* ``vps_operations`` 只保存脱敏参数与结构化进度，证书私钥、ACME 账户密钥、
  DNS Token 一律不进入数据库。
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.types import EncryptedText
from app.models.mixins import TimestampMixin


class VpsServerStatus(str, Enum):
    """SSH 探活结果。"""

    unknown = "unknown"
    online = "online"
    offline = "offline"


class VpsAuthMethod(str, Enum):
    """SSH 认证方式。"""

    password = "password"
    key = "key"


class VpsPanelStatus(str, Enum):
    """面板状态。"""

    pending = "pending"
    installed = "installed"
    failed = "failed"


class VpsCertificateStatus(str, Enum):
    """证书状态。"""

    pending = "pending"
    active = "active"
    expiring = "expiring"
    expired = "expired"
    failed = "failed"


class VpsOperationStatus(str, Enum):
    """运维操作状态。"""

    running = "running"
    succeeded = "succeeded"
    failed = "failed"


class VpsCamouflageSiteStatus(str, Enum):
    """Reality 混淆网页状态。"""

    pending = "pending"
    active = "active"
    failed = "failed"


PANEL_KIND_XUI = "3x-ui"
PANEL_KIND_SUI = "s-ui"


class VpsServer(Base, TimestampMixin):
    """一台可通过 SSH 管理的服务器。"""

    __tablename__ = "vps_servers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    host: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    # 节点分享链接使用的对外地址；为空时依次回退到面板域名、SSH 主机地址。
    node_host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ssh_port: Mapped[int] = mapped_column(Integer, nullable=False, default=22)
    ssh_user: Mapped[str] = mapped_column(String(64), nullable=False, default="root")
    auth_method: Mapped[str] = mapped_column(
        String(16), nullable=False, default=VpsAuthMethod.password.value
    )
    password: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)
    private_key: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)

    # SSH 可经本地 SOCKS5 / HTTP CONNECT 代理建立，用于直连 TCP 被阻断的环境。
    proxy_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    proxy_type: Mapped[str] = mapped_column(String(16), nullable=False, default="socks5")
    proxy_host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    proxy_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    proxy_username: Mapped[str | None] = mapped_column(String(255), nullable=True)
    proxy_password: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)

    # TOFU：首次连接记录指纹，之后指纹变化必须阻断并要求人工确认。
    host_key_fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True)
    host_key_algorithm: Mapped[str | None] = mapped_column(String(64), nullable=True)

    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=VpsServerStatus.unknown.value, index=True
    )
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    remark: Mapped[str | None] = mapped_column(Text, nullable=True)

    panels: Mapped[list["VpsPanel"]] = relationship(
        back_populates="server", cascade="all, delete-orphan", passive_deletes=True
    )
    certificates: Mapped[list["VpsCertificate"]] = relationship(
        back_populates="server", cascade="all, delete-orphan", passive_deletes=True
    )
    camouflage_sites: Mapped[list["VpsCamouflageSite"]] = relationship(
        back_populates="server", cascade="all, delete-orphan", passive_deletes=True
    )

    def __repr__(self) -> str:  # pragma: no cover - 调试输出不含凭据
        return (
            f"VpsServer(id={self.id!r}, name={self.name!r}, host={self.host!r}, "
            f"status={self.status!r})"
        )


class VpsPanel(Base, TimestampMixin):
    """服务器上的 3x-ui 或 S-UI 面板。"""

    __tablename__ = "vps_panels"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    server_id: Mapped[int] = mapped_column(
        ForeignKey("vps_servers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kind: Mapped[str] = mapped_column(String(32), nullable=False, default=PANEL_KIND_XUI)
    version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scheme: Mapped[str] = mapped_column(String(8), nullable=False, default="https")
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    web_base_path: Mapped[str] = mapped_column(String(128), nullable=False, default="/")
    # tunnel：只监听 127.0.0.1，经 SSH 隧道访问；public：域名 + HTTPS 直连。
    access_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="tunnel")
    domain: Mapped[str | None] = mapped_column(String(255), nullable=True)
    username: Mapped[str] = mapped_column(String(64), nullable=False, default="admin")
    password: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)

    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=VpsPanelStatus.pending.value, index=True
    )
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_ok: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    server: Mapped[VpsServer] = relationship(back_populates="panels")
    certificates: Mapped[list["VpsCertificate"]] = relationship(back_populates="panel")

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"VpsPanel(id={self.id!r}, server_id={self.server_id!r}, kind={self.kind!r}, "
            f"port={self.port!r}, status={self.status!r})"
        )


class VpsCertificate(Base, TimestampMixin):
    """面板或节点 TLS 证书的元数据（不含私钥）。"""

    __tablename__ = "vps_certificates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    server_id: Mapped[int] = mapped_column(
        ForeignKey("vps_servers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    panel_id: Mapped[int | None] = mapped_column(
        ForeignKey("vps_panels.id", ondelete="SET NULL"), nullable=True, index=True
    )
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    purpose: Mapped[str] = mapped_column(String(16), nullable=False, default="panel")
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="dns-01")
    provider: Mapped[str] = mapped_column(String(32), nullable=False, default="cloudflare")
    cert_path: Mapped[str] = mapped_column(String(512), nullable=False)
    key_path: Mapped[str] = mapped_column(String(512), nullable=False)
    issuer: Mapped[str | None] = mapped_column(String(255), nullable=True)
    not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=VpsCertificateStatus.pending.value, index=True
    )
    auto_renew: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_renewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    server: Mapped[VpsServer] = relationship(back_populates="certificates")
    panel: Mapped[VpsPanel | None] = relationship(back_populates="certificates")

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"VpsCertificate(id={self.id!r}, domain={self.domain!r}, "
            f"purpose={self.purpose!r}, status={self.status!r})"
        )


class VpsCamouflageSite(Base, TimestampMixin):
    """Reality 回落使用的本机静态 HTTPS 网站。

    网站不申请独立证书，只引用项目统一证书目录中的证书。一个证书记录最多对应
    一个混淆站，确保面板、TLS 入站和 Reality 回落消费的是同一张证书。
    """

    __tablename__ = "vps_camouflage_sites"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    server_id: Mapped[int] = mapped_column(
        ForeignKey("vps_servers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    certificate_id: Mapped[int] = mapped_column(
        ForeignKey("vps_certificates.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
        index=True,
    )
    panel_id: Mapped[int | None] = mapped_column(
        ForeignKey("vps_panels.id", ondelete="SET NULL"), nullable=True, index=True
    )
    reality_inbound_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    local_port: Mapped[int] = mapped_column(Integer, nullable=False, default=8443)
    root_dir: Mapped[str] = mapped_column(String(512), nullable=False)
    config_path: Mapped[str] = mapped_column(String(512), nullable=False)
    site_title: Mapped[str] = mapped_column(String(120), nullable=False)
    site_description: Mapped[str] = mapped_column(String(500), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=VpsCamouflageSiteStatus.pending.value,
        index=True,
    )
    reality_bound: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    certificate_fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True)
    response_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    public_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resolved_ips: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    verification: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    last_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    server: Mapped[VpsServer] = relationship(back_populates="camouflage_sites")
    certificate: Mapped[VpsCertificate] = relationship()
    panel: Mapped[VpsPanel | None] = relationship()

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"VpsCamouflageSite(id={self.id!r}, server_id={self.server_id!r}, "
            f"domain={self.domain!r}, status={self.status!r})"
        )


class VpsOperation(Base, TimestampMixin):
    """一次 VPS/面板/证书操作的审计与任务状态。

    ``params`` 只保存可安全回显的参数（域名、端口、协议等），密码与 Token
    通过独立的一次性参数文件传给脚本，不会写进这里。
    """

    __tablename__ = "vps_operations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    server_id: Mapped[int | None] = mapped_column(
        ForeignKey("vps_servers.id", ondelete="CASCADE"), nullable=True, index=True
    )
    panel_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=VpsOperationStatus.running.value, index=True
    )
    idempotency_key: Mapped[str | None] = mapped_column(
        String(64), nullable=True, unique=True, index=True
    )
    params: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    steps: Mapped[list[Any]] = mapped_column(JSON, nullable=False, default=list)
    result: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"VpsOperation(id={self.id!r}, action={self.action!r}, "
            f"status={self.status!r})"
        )
