"""健康检查接口。

``GET /api/health`` 用于确认应用进程与数据库的真实状态，
不返回任何虚构数据：数据库不可用时会返回 503。
"""

from __future__ import annotations

import logging
import time
from dataclasses import asdict

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.crypto import encryption_configured
from app.core.redaction import redact_text
from app.db.alembic_utils import get_database_revision, get_head_revision
from app.db.session import get_db
from app.scheduler import SCHEDULER_MODE, SINGLE_PROCESS_NOTE, get_scheduler
from app.schemas.health import DatabaseHealth, EncryptionHealth, HealthResponse
from app.schemas.task import SchedulerStatusRead

logger = logging.getLogger(__name__)

router = APIRouter(tags=["系统"])

STATUS_OK = "ok"
STATUS_DEGRADED = "degraded"
STATUS_ERROR = "error"


def _uptime_seconds(request: Request) -> float:
    started_at = getattr(request.app.state, "started_at", None)
    if started_at is None:
        return 0.0
    return round(max(time.monotonic() - started_at, 0.0), 3)


def _check_database(db: Session) -> DatabaseHealth:
    """执行真实查询以确认数据库可用，并核对迁移版本。"""
    settings = get_settings()
    base = {
        "driver": settings.database_driver,
        "url": settings.database_url_display,
    }

    try:
        db.execute(text("SELECT 1"))
        revision = get_database_revision(db.connection())
    except Exception as exc:  # noqa: BLE001 - 健康检查需要捕获所有异常并如实上报
        logger.warning("数据库健康检查失败: %s", redact_text(str(exc)))
        return DatabaseHealth(
            status=STATUS_ERROR,
            # 异常文本可能带出连接串（含凭据），输出前统一脱敏并截断
            detail=f"{type(exc).__name__}: {redact_text(str(exc))[:200]}",
            revision=None,
            **base,
        )

    try:
        head_revision = get_head_revision()
    except Exception as exc:  # noqa: BLE001 - 迁移脚本不可读时不影响数据库可用性判断
        logger.warning("读取迁移版本失败: %s", exc)
        return DatabaseHealth(
            status=STATUS_OK,
            revision=revision,
            detail=f"迁移脚本不可读: {type(exc).__name__}",
            **base,
        )

    if head_revision is not None and revision != head_revision:
        return DatabaseHealth(
            status=STATUS_DEGRADED,
            revision=revision,
            detail=f"数据库迁移未执行到最新版本（数据库={revision or '未初始化'}，最新={head_revision}）",
            **base,
        )

    return DatabaseHealth(status=STATUS_OK, revision=revision, **base)


def _check_encryption() -> EncryptionHealth:
    """检查数据加密密钥是否可用；只返回布尔值，不返回密钥或密钥摘要。"""
    if encryption_configured():
        return EncryptionHealth(configured=True)
    return EncryptionHealth(
        configured=False,
        detail=(
            "未配置可用的数据加密密钥（PROXYHUB_ENCRYPTION_KEY / PROXYHUB_ENCRYPTION_KEY_FILE）："
            "订阅地址与节点凭据的读写会返回 503"
        ),
    )


def _check_scheduler(settings) -> SchedulerStatusRead:
    """调度器状态。

    这里会明确写出"单进程"限制：调度器与刷新互斥锁都只作用于当前进程，
    多 worker / 多副本部署会让同一订阅被重复调度。
    """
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


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="检查应用与数据库状态",
    responses={503: {"model": HealthResponse, "description": "数据库不可用"}},
)
def health(request: Request, response: Response, db: Session = Depends(get_db)) -> HealthResponse:
    settings = get_settings()
    database = _check_database(db)
    encryption = _check_encryption()
    scheduler = _check_scheduler(settings)

    if database.status == STATUS_ERROR:
        overall = STATUS_ERROR
        response.status_code = 503
    elif (
        database.status == STATUS_DEGRADED
        or not encryption.configured
        or (scheduler.enabled and not scheduler.running)
    ):
        # 数据库正常但缺少加密密钥、或调度器应运行却没有运行时，属于"部分降级"
        overall = STATUS_DEGRADED
    else:
        overall = STATUS_OK

    return HealthResponse(
        status=overall,
        app=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
        uptime_seconds=_uptime_seconds(request),
        database=database,
        encryption=encryption,
        scheduler=scheduler,
    )