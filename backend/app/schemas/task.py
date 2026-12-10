"""后台任务与任务日志的请求、响应模型。

任务日志只包含脱敏内容：没有订阅地址、UUID、密码或密钥。
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class TaskRunRead(BaseModel):
    """一条任务执行记录。"""

    model_config = ConfigDict(from_attributes=True)

    id: int
    task_type: str = Field(description="任务类型：subscription_refresh / ddns_sync")
    subscription_id: int | None = Field(description="关联订阅；订阅被删除后为 null")
    subscription_name: str | None = Field(description="执行时的订阅名称快照")
    ddns_record_id: int | None = Field(description="关联 DDNS 记录；记录被删除后为 null")
    ddns_record_name: str | None = Field(description="执行时的 DDNS 记录名称快照")
    trigger: str = Field(description="触发来源：manual / scheduled")
    status: str = Field(description="running / success / partial / empty / skipped / failed")
    planned_at: datetime | None = Field(description="计划时间（定时任务才有）")
    started_at: datetime
    finished_at: datetime | None
    duration_ms: int | None = Field(description="耗时（毫秒）")
    added: int
    updated: int
    removed: int
    duplicate: int
    failed: int
    node_count: int
    message: str | None = Field(description="结果摘要（不含敏感信息）")
    error: str | None = Field(description="脱敏后的错误摘要")


class TaskSummary(BaseModel):
    """任务日志概览。"""

    total: int
    running: int
    by_status: dict[str, int] = Field(description="按最终状态统计的条数")
    last_run: TaskRunRead | None = None
    failed_last_24h: int
    retention_days: int = Field(description="任务日志保留天数")
    max_rows: int = Field(description="任务日志最大保留条数")


class TaskCleanupResult(BaseModel):
    """主动清理历史任务日志的结果。"""

    removed: int = Field(description="删除的记录条数")
    retention_days: int
    max_rows: int
    keep: int = Field(description="清理后保留的记录条数")


class SubscriptionScheduleUpdate(BaseModel):
    """启用/停用自动刷新，或修改刷新周期。"""

    auto_refresh_enabled: bool
    auto_refresh_interval_minutes: int | None = Field(
        default=None, ge=1, description="自动刷新周期（分钟）；启用时必填"
    )


class SchedulerStatusRead(BaseModel):
    """调度器状态。"""

    enabled: bool = Field(description="配置中是否启用了调度器")
    running: bool = Field(description="调度线程当前是否在运行")
    mode: str = Field(description="运行模式，当前固定为 single-process")
    poll_seconds: float
    pid: int | None = None
    started_at: datetime | None = None
    last_tick_at: datetime | None = None
    note: str = Field(description="单进程限制说明")