"""代理节点模型。"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import TYPE_CHECKING, Any

from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.types import EncryptedJSON
from app.models.mixins import TimestampMixin

if TYPE_CHECKING:
    from app.models.node_subscription import NodeSubscription


class ProxyProtocol(str, Enum):
    """支持的协议类型。"""

    vless = "vless"
    vmess = "vmess"
    trojan = "trojan"
    shadowsocks = "shadowsocks"
    anytls = "anytls"
    hysteria2 = "hysteria2"
    tuic = "tuic"


class NodeOrigin(str, Enum):
    """节点来源：手动添加、机场订阅或 VPS 面板。"""

    manual = "manual"
    subscription = "subscription"
    panel = "panel"


class Node(Base, TimestampMixin):
    """代理节点。

    ``params`` 只保存该协议确实支持的字段（见 app/services/share_link_parser.py），
    不同协议不会共用同一组参数。

    ``params`` 里含有 UUID、密码、插件参数等可直接冒用该节点的凭据，
    因此以密文形式落库（见 app/db/types.py 与 app/core/crypto.py），
    只在生成 Mihomo 配置或管理界面读取时于内存中解密。
    ``server`` / ``port`` / ``name`` / ``fingerprint`` 是路由与去重信息而非凭据，
    保持明文以便索引、筛选与去重查询。
    """

    __tablename__ = "nodes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    protocol: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    server: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    params: Mapped[dict[str, Any]] = mapped_column(EncryptedJSON, nullable=False, default=dict)
    remark: Mapped[str | None] = mapped_column(Text, nullable=True)

    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    # 用户在节点管理里显式启停后置为 True，面板同步不得覆盖 enabled
    enabled_override: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    origin: Mapped[str] = mapped_column(String(16), nullable=False, default=NodeOrigin.manual.value, index=True)
    # 用户手动编辑过（或手动导入）的节点，订阅刷新不得覆盖其内容
    manual_override: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    # VPS 面板来源关联。panel_id 不用外键，面板登记删除时由业务层标记 orphaned。
    panel_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    inbound_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    client_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sync_state: Mapped[str] = mapped_column(
        String(16), nullable=False, default="manual", index=True
    )
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # 依据规范化后的协议参数计算的稳定指纹，用于去重；不对外暴露
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)

    subscription_links: Mapped[list["NodeSubscription"]] = relationship(
        back_populates="node",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    def __repr__(self) -> str:  # pragma: no cover - 仅用于调试，不含认证信息
        return f"Node(id={self.id!r}, protocol={self.protocol!r}, origin={self.origin!r})"
