"""DDNS 接口的请求与响应模型（第四阶段 D）。

响应里**不会**出现完整探测地址、provider 凭据或任何密钥：
探测地址只返回脱敏形式，provider 配置只返回键名。
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class DdnsProviderRead(BaseModel):
    """一个 DDNS provider 的公开描述。"""

    slug: str
    display_name: str
    summary: str
    requires_credentials: bool
    real_network: bool = Field(description="是否会访问真实网络；当前内置 provider 为 false")
    record_types: list[str]


class DdnsProviderListRead(BaseModel):
    items: list[DdnsProviderRead]
    note: str


class DdnsRecordRead(BaseModel):
    """一条 DDNS 记录（已脱敏）。"""

    id: int
    name: str
    provider: str
    provider_display_name: str
    domain: str
    record_type: str
    ttl: int
    enabled: bool
    ip_source: str = Field(description="manual / probe")
    manual_ip: str | None = Field(description="手工填写的 IPv4（探测模式为空）")
    probe_url_masked: str | None = Field(description="脱敏后的探测地址")
    provider_config_keys: list[str] = Field(description="provider 配置的键名，不含值")
    auto_sync_enabled: bool
    sync_interval_minutes: int | None
    next_sync_at: datetime | None
    last_ip: str | None
    last_synced_at: datetime | None = Field(description="最近一次成功同步的时间")
    last_status: str = Field(description="never / success / unchanged / failed")
    last_error: str | None = Field(description="脱敏后的错误摘要")
    last_duration_ms: int | None
    created_at: datetime
    updated_at: datetime


class DdnsRecordCreate(BaseModel):
    name: str = Field(max_length=128)
    provider: str = Field(default="mock", max_length=32)
    domain: str = Field(max_length=255)
    record_type: str = Field(default="A", max_length=8, description="本阶段只支持 A")
    ttl: int = Field(default=600, ge=60, le=86400)
    enabled: bool = True
    ip_source: str = Field(default="manual", description="manual / probe")
    manual_ip: str | None = Field(default=None, max_length=45)
    probe_url: str | None = Field(default=None, max_length=2048)
    provider_config: dict[str, Any] | None = None
    auto_sync_enabled: bool = False
    sync_interval_minutes: int | None = Field(default=None, ge=1)


class DdnsRecordUpdate(BaseModel):
    """部分更新；未出现的字段保持原值。"""

    name: str | None = Field(default=None, max_length=128)
    provider: str | None = Field(default=None, max_length=32)
    domain: str | None = Field(default=None, max_length=255)
    record_type: str | None = Field(default=None, max_length=8)
    ttl: int | None = Field(default=None, ge=60, le=86400)
    enabled: bool | None = None
    ip_source: str | None = None
    manual_ip: str | None = Field(default=None, max_length=45)
    probe_url: str | None = Field(default=None, max_length=2048)
    provider_config: dict[str, Any] | None = None
    auto_sync_enabled: bool | None = None
    sync_interval_minutes: int | None = Field(default=None, ge=1)


class DdnsScheduleUpdate(BaseModel):
    """启用/停用自动同步，或修改周期。"""

    auto_sync_enabled: bool
    sync_interval_minutes: int | None = Field(default=None, ge=1)


class DdnsSyncResult(BaseModel):
    """一次同步的结果。"""

    status: str = Field(description="success / unchanged / failed")
    ip: str | None
    previous_ip: str | None
    updated: bool = Field(description="是否真的提交了更新")
    provider: str
    message: str
    error: str | None = Field(description="脱敏后的错误摘要")
    duration_ms: int


class DdnsDeleteResult(BaseModel):
    record_id: int
    name: str


class DdnsSyncRequest(BaseModel):
    force: bool = Field(
        default=False,
        description="即使探测到的地址与上次一致也强制调用 provider",
    )
