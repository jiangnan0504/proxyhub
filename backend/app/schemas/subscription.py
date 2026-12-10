"""机场订阅的请求与响应模型。"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class SubscriptionCreate(BaseModel):
    """新增订阅。``url`` 只在写入时提交，响应中只返回脱敏地址。"""

    name: str = Field(min_length=1, max_length=128)
    url: str = Field(min_length=1, max_length=2048, description="订阅地址（可能含令牌，响应中会脱敏）")
    enabled: bool = True


class SubscriptionUpdate(BaseModel):
    """编辑订阅。``url`` 留空表示不修改。"""

    name: str | None = Field(default=None, min_length=1, max_length=128)
    url: str | None = Field(default=None, min_length=1, max_length=2048)
    enabled: bool | None = None


class SubscriptionRead(BaseModel):
    """订阅详情；``url_masked`` 为脱敏地址。"""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    url_masked: str
    enabled: bool
    last_refresh_at: datetime | None
    last_refresh_status: str = Field(description="never / success / partial / failed")
    last_error: str | None
    node_count: int
    last_added: int
    last_updated: int
    last_removed: int
    last_duplicate: int
    last_failed: int
    auto_refresh_enabled: bool = Field(description="是否启用自动刷新")
    auto_refresh_interval_minutes: int | None = Field(description="自动刷新周期（分钟）")
    next_refresh_at: datetime | None = Field(description="下一次计划刷新时间")
    created_at: datetime
    updated_at: datetime


class SubscriptionUrlRead(BaseModel):
    """显式查看完整订阅地址（仅在用户主动操作时调用）。"""

    url: str


class SubscriptionRefreshResult(BaseModel):
    """一次手动刷新的结果。"""

    status: str = Field(description="success / partial / empty / failed")
    added: int
    updated: int
    removed: int
    duplicate: int
    failed: int
    node_count: int
    parsed_total: int
    duration_ms: int
    error: str | None = None
    message: str


class SubscriptionDeleteResult(BaseModel):
    """删除订阅的结果。"""

    removed_nodes: int = Field(description="随订阅一并删除的节点数（仅限该订阅独有且非手动维护）")
    kept_nodes: int = Field(description="保留的节点数（手动维护或仍被其他订阅提供）")