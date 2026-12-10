"""节点的请求与响应模型。"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.node import ProxyProtocol

PROTOCOL_VALUES = tuple(item.value for item in ProxyProtocol)


class NodeCreate(BaseModel):
    """新增手动节点。``params`` 只接受该协议支持的字段。"""

    name: str = Field(min_length=1, max_length=128, description="节点名称")
    protocol: str = Field(description="协议：vless / vmess / trojan / shadowsocks / anytls / hysteria2 / tuic")
    server: str = Field(min_length=1, max_length=255, description="服务器地址")
    port: int = Field(ge=1, le=65535, description="端口")
    params: dict[str, Any] = Field(default_factory=dict, description="协议参数（UUID、密码、传输方式等）")
    remark: str | None = Field(default=None, max_length=500, description="备注")
    enabled: bool = Field(default=True, description="是否启用")

    @field_validator("protocol")
    @classmethod
    def _validate_protocol(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in PROTOCOL_VALUES:
            raise ValueError(f"协议必须是以下之一：{', '.join(PROTOCOL_VALUES)}")
        return normalized


class NodeUpdate(BaseModel):
    """编辑节点，所有字段可选。"""

    name: str | None = Field(default=None, min_length=1, max_length=128)
    protocol: str | None = None
    server: str | None = Field(default=None, min_length=1, max_length=255)
    port: int | None = Field(default=None, ge=1, le=65535)
    params: dict[str, Any] | None = None
    remark: str | None = Field(default=None, max_length=500)
    enabled: bool | None = None

    @field_validator("protocol")
    @classmethod
    def _validate_protocol(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if normalized not in PROTOCOL_VALUES:
            raise ValueError(f"协议必须是以下之一：{', '.join(PROTOCOL_VALUES)}")
        return normalized


class NodeEnabledUpdate(BaseModel):
    """启用状态修改。"""

    enabled: bool


class NodeRead(BaseModel):
    """节点详情。敏感参数按原样返回给管理界面，界面默认不显示明文。"""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    protocol: str
    server: str
    port: int
    params: dict[str, Any]
    remark: str | None
    enabled: bool
    enabled_override: bool = Field(description="是否由用户在节点管理中显式启停（面板同步不会覆盖）")
    origin: str = Field(description="来源：manual（手动）、subscription（机场订阅）或 panel（VPS 面板）")
    manual_override: bool = Field(description="是否被用户手动编辑过（订阅刷新不会覆盖）")
    panel_id: int | None = None
    inbound_id: int | None = None
    client_email: str | None = None
    sync_state: str = Field(default="manual", description="同步状态：manual / linked / missing / orphaned")
    last_synced_at: datetime | None = None
    subscription_names: list[str] = Field(default_factory=list, description="提供该节点的订阅名称")
    created_at: datetime
    updated_at: datetime


class NodeImportRequest(BaseModel):
    """分享链接批量导入。"""

    content: str = Field(min_length=1, max_length=2_000_000, description="分享链接文本（每行一条，也支持 Base64）")


class NodeImportResult(BaseModel):
    """批量导入结果统计。"""

    total: int = Field(description="参与解析的行数")
    added: int
    duplicate: int
    failed: int
    errors: list[str] = Field(default_factory=list, description="失败原因摘要（不含原始链接）")


class NodeShareLink(BaseModel):
    """节点分享链接。链接内含凭据，仅通过已认证的管理接口返回。"""

    node_id: int
    name: str
    protocol: str
    link: str = Field(description="支持该协议的客户端（v2rayN / v2rayNG / sing-box / Mihomo）可直接导入的分享链接")


class NodeConnectivityRequest(BaseModel):
    """批量连通性探测请求。"""

    node_ids: list[int] = Field(
        min_length=1,
        max_length=100,
        description="要探测的节点 ID，单次最多 100 个",
    )

    @field_validator("node_ids")
    @classmethod
    def _validate_node_ids(cls, value: list[int]) -> list[int]:
        if any(node_id <= 0 for node_id in value):
            raise ValueError("节点 ID 必须为正整数")
        return list(dict.fromkeys(value))


class NodeConnectivityResult(BaseModel):
    """单个节点的连通性探测结果。"""

    node_id: int
    available: bool | None = Field(
        description="是否可达；None 表示当前探测方式无法确认（例如 Hysteria2 启用混淆）"
    )
    status: Literal[
        "available",
        "timeout",
        "refused",
        "unreachable",
        "dns_error",
        "unknown",
        "error",
    ]
    latency_ms: int | None = Field(description="连接延迟（毫秒），探测失败时为空")
    method: Literal["tcp", "udp_quic", "clash"] = Field(description="探测方式")
    source: Literal["server", "clash"] = Field(
        default="server", description="结果来源：server=服务器端口探测，clash=本机 Clash 实测上报"
    )
    detail: str | None = Field(default=None, description="失败或无法确认时的中文说明")
    checked_at: datetime = Field(description="探测完成时间（UTC）")


class NodeConnectivityReport(BaseModel):
    """批量连通性探测结果。"""

    results: list[NodeConnectivityResult]
    checked_at: datetime = Field(description="整批探测完成时间（UTC）")
    note: str = Field(description="探测范围说明")


class NodeProbeTarget(BaseModel):
    """探针可上报的节点标识（不包含地址与凭据）。"""

    id: int
    name: str


class NodeProbeTargets(BaseModel):
    items: list[NodeProbeTarget]


class ProbeReportItem(BaseModel):
    """本机 Clash 的单个节点实测结果。"""

    node_id: int = Field(gt=0)
    available: bool
    latency_ms: int | None = Field(default=None, ge=0, le=600_000)
    status: Literal[
        "available",
        "timeout",
        "refused",
        "unreachable",
        "dns_error",
        "unknown",
        "error",
    ] = "available"
    detail: str | None = Field(default=None, max_length=500)


class ProbeReportRequest(BaseModel):
    source: Literal["clash"] = Field(default="clash", description="上报来源")
    results: list[ProbeReportItem] = Field(min_length=1, max_length=500)


class ProbeReportAck(BaseModel):
    accepted: int
    ignored: int
    checked_at: datetime
