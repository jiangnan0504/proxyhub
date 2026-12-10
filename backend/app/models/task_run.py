"""后台任务的执行记录模型。"""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class TaskType(str, Enum):
    """任务类型。

    ``subscription_refresh``：刷新机场订阅（第四阶段 B）。
    ``ddns_sync``：把 DDNS 记录同步到当前公网地址（第四阶段 D）。
    """

    subscription_refresh = "subscription_refresh"
    ddns_sync = "ddns_sync"


class TaskTrigger(str, Enum):
    """触发来源。"""

    manual = "manual"
    scheduled = "scheduled"


class TaskRunStatus(str, Enum):
    """任务最终状态。

    ``running`` 只出现在任务执行过程中；进程被强杀时可能留下 ``running`` 行，
    由调度器启动时的恢复逻辑标记为 ``failed``。
    ``empty`` 表示"订阅内容有效但没有节点"，与 ``failed`` 明确区分。
    ``skipped`` 表示本次没有真正执行刷新（例如该订阅正在被手动刷新）。
    """

    running = "running"
    success = "success"
    partial = "partial"
    empty = "empty"
    skipped = "skipped"
    failed = "failed"


FINISHED_TASK_STATUSES = frozenset(
    {
        TaskRunStatus.success.value,
        TaskRunStatus.partial.value,
        TaskRunStatus.empty.value,
        TaskRunStatus.skipped.value,
        TaskRunStatus.failed.value,
    }
)


class TaskRun(Base):
    """一次任务执行记录。

    日志用途决定了它**只能保存脱敏后的内容**：不保存订阅 URL、节点密码、UUID、
    加密密钥或任何完整凭据。错误摘要写入前统一经过 :func:`app.core.redaction.redact_text`。
    """

    __tablename__ = "task_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    task_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default=TaskType.subscription_refresh.value, index=True
    )
    # 订阅被删除后保留历史记录，因此用 SET NULL 而不是级联删除
    subscription_id: Mapped[int | None] = mapped_column(
        ForeignKey("subscriptions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # 订阅名称可能被改名或删除，这里保存当时的快照，便于回看历史
    subscription_name: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # DDNS 任务（task_type=ddns_sync）的关联记录；记录被删除后同样保留历史
    ddns_record_id: Mapped[int | None] = mapped_column(
        ForeignKey("ddns_records.id", ondelete="SET NULL"), nullable=True, index=True
    )
    ddns_record_name: Mapped[str | None] = mapped_column(String(128), nullable=True)

    trigger: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, index=True)

    # 计划时间（定时任务才有）、实际开始与结束时间
    planned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # 与订阅刷新完全一致的统计口径
    added: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    removed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duplicate: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    node_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    # 结果摘要与脱敏后的错误摘要
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    def __repr__(self) -> str:  # pragma: no cover - 仅用于调试
        return (
            f"TaskRun(id={self.id!r}, type={self.task_type!r}, "
            f"trigger={self.trigger!r}, status={self.status!r})"
        )