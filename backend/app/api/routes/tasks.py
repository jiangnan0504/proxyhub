"""后台任务与任务日志接口。

所有接口都注册在管理分组下，因此沿用既有的管理员认证依赖
（:func:`app.api.deps.require_admin`）；未认证一律 401/503，不存在公开的任务控制接口。

返回内容只有脱敏后的摘要：不包含订阅地址、节点 UUID、密码或密钥。
"""

from __future__ import annotations

import logging
from dataclasses import asdict
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.mixins import utcnow
from app.models.task_run import FINISHED_TASK_STATUSES, TaskRun, TaskRunStatus, TaskType
from app.scheduler import SCHEDULER_MODE, SINGLE_PROCESS_NOTE, get_scheduler
from app.schemas.common import Page, build_page_meta
from app.schemas.task import (
    SchedulerStatusRead,
    TaskCleanupResult,
    TaskRunRead,
    TaskSummary,
)
from app.services import task_service
from app.services.errors import ValidationError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/tasks", tags=["任务日志"])

KNOWN_STATUSES = tuple(status.value for status in TaskRunStatus)
KNOWN_TYPES = tuple(task_type.value for task_type in TaskType)


def _validate_status(value: str | None) -> str | None:
    if value is None:
        return None
    if value not in KNOWN_STATUSES:
        raise ValidationError(f"未知的任务状态：{value}")
    return value


def _validate_task_type(value: str | None) -> str | None:
    if value is None:
        return None
    if value not in KNOWN_TYPES:
        raise ValidationError(f"未知的任务类型：{value}")
    return value


def _scheduler_status(settings: Settings) -> SchedulerStatusRead:
    scheduler = get_scheduler()
    if scheduler is None:
        return SchedulerStatusRead(
            enabled=False,
            running=False,
            mode=SCHEDULER_MODE,
            poll_seconds=float(settings.scheduler_poll_seconds),
            pid=None,
            started_at=None,
            last_tick_at=None,
            note=SINGLE_PROCESS_NOTE,
        )
    return SchedulerStatusRead(**asdict(scheduler.status()))


@router.get("", response_model=Page[TaskRunRead], summary="任务日志列表")
def read_task_runs(
    page: int = Query(1, ge=1),
    page_size: int | None = Query(None, ge=1),
    status: str | None = Query(None, description="按状态筛选"),
    subscription_id: int | None = Query(None, description="按订阅筛选"),
    task_type: str | None = Query(None, description="按任务类型筛选"),
    started_after: datetime | None = Query(None, description="开始时间不早于"),
    started_before: datetime | None = Query(None, description="开始时间不晚于"),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Page[TaskRunRead]:
    page_size_value = page_size or settings.default_page_size
    if page_size_value > settings.max_page_size:
        raise ValidationError(f"每页条数不能超过 {settings.max_page_size}")

    items, total = task_service.list_task_runs(
        db,
        page=page,
        page_size=page_size_value,
        status=_validate_status(status),
        subscription_id=subscription_id,
        task_type=_validate_task_type(task_type),
        started_after=started_after,
        started_before=started_before,
    )
    return Page[TaskRunRead](
        items=[TaskRunRead.model_validate(item) for item in items],
        meta=build_page_meta(page=page, page_size=page_size_value, total=total),
    )


@router.get("/summary", response_model=TaskSummary, summary="任务日志概览")
def read_task_summary(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> TaskSummary:
    counts = task_service.task_status_counts(db)
    last_run = task_service.last_task_run(db)
    return TaskSummary(
        total=sum(counts.values()),
        running=counts.get(TaskRunStatus.running.value, 0),
        by_status={
            status: counts.get(status, 0)
            for status in KNOWN_STATUSES
            if status in FINISHED_TASK_STATUSES or counts.get(status)
        },
        last_run=TaskRunRead.model_validate(last_run) if last_run is not None else None,
        failed_last_24h=task_service.failed_runs_since(db, utcnow() - timedelta(hours=24)),
        retention_days=settings.task_log_retention_days,
        max_rows=settings.task_log_max_rows,
    )


@router.get("/scheduler", response_model=SchedulerStatusRead, summary="调度器状态")
def read_scheduler(settings: Settings = Depends(get_settings)) -> SchedulerStatusRead:
    return _scheduler_status(settings)


@router.post("/cleanup", response_model=TaskCleanupResult, summary="清理历史任务日志")
def cleanup_task_logs(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> TaskCleanupResult:
    removed = task_service.cleanup_task_runs(
        db,
        retention_days=settings.task_log_retention_days,
        max_rows=settings.task_log_max_rows,
    )
    keep = db.scalar(select(func.count()).select_from(TaskRun)) or 0
    logger.info("手动清理任务日志：删除 %s 条，保留 %s 条", removed, keep)
    return TaskCleanupResult(
        removed=removed,
        retention_days=settings.task_log_retention_days,
        max_rows=settings.task_log_max_rows,
        keep=keep,
    )


@router.get("/{task_id}", response_model=TaskRunRead, summary="任务详情")
def read_task_run(task_id: int, db: Session = Depends(get_db)) -> TaskRunRead:
    return TaskRunRead.model_validate(task_service.get_task_run(db, task_id))