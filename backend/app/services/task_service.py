"""任务执行与任务日志服务（第四阶段 B）。

职责：
* 把"订阅刷新"包装成一条可查询的任务执行记录（:class:`app.models.task_run.TaskRun`）；
* 为调度器提供"认领到期任务""启动时恢复计划""清理僵尸记录"的数据库操作；
* 提供任务日志的查询与保留策略。

设计要点：
* **复用现有刷新锁**：手动刷新与定时刷新走同一把
  :func:`app.services.refresh_lock.subscription_refresh_lock`，两者天然不会同时执行；
  定时任务也不会重复执行。
* **状态落库而不是只放内存**：自动刷新计划写在 ``subscriptions.next_refresh_at``，
  执行记录写在 ``task_runs``，因此应用重启后仍能恢复，也能追溯历史。
* **日志只保存脱敏内容**：不写订阅地址、UUID、密码或密钥；
  错误摘要统一经过 :func:`app.core.redaction.redact_text`。

本阶段的调度器与刷新锁都只覆盖**单个后端进程**，
因此系统只支持 ``uvicorn`` 单进程运行（见 README「定时任务」一节与 ``/api/health``）。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.redaction import redact_text, safe_error_message
from app.db.chunking import iter_chunks
from app.models.mixins import as_utc, utcnow
from app.models.subscription import Subscription
from app.models.task_run import (
    TaskRun,
    TaskRunStatus,
    TaskTrigger,
    TaskType,
)
from app.services import config_generation_service, subscription_service
from app.services.errors import ConflictError, NotFoundError, ValidationError
from app.services.refresh_lock import subscription_refresh_lock
from app.services.subscription_service import RefreshOutcome

logger = logging.getLogger(__name__)

MAX_ERROR_LENGTH = 500
MAX_MESSAGE_LENGTH = 500

INTERRUPTED_MESSAGE = "任务未正常结束（应用重启或进程被强制结束），已标记为失败"
SKIPPED_MESSAGE = "该订阅正在刷新中，本次定时任务已跳过，下一周期会再次尝试"

# 订阅刷新状态 → 任务状态（两者取值一致，这里显式映射以固定契约）
_STATUS_MAP = {
    "success": TaskRunStatus.success.value,
    "partial": TaskRunStatus.partial.value,
    "empty": TaskRunStatus.empty.value,
    "failed": TaskRunStatus.failed.value,
}


def _clip(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text[:limit] if text else None


@dataclass(frozen=True)
class ClaimedSubscription:
    """一次被本进程认领的到期定时任务。"""

    subscription_id: int
    planned_at: datetime


# --------------------------------------------------------------------------- #
# 执行记录
# --------------------------------------------------------------------------- #

def _begin_run(
    db: Session,
    subscription: Subscription,
    *,
    trigger: str,
    planned_at: datetime | None = None,
) -> TaskRun:
    """写入一条"运行中"的任务记录。"""
    run = TaskRun(
        task_type=TaskType.subscription_refresh.value,
        subscription_id=subscription.id,
        subscription_name=subscription.name,
        trigger=trigger,
        status=TaskRunStatus.running.value,
        planned_at=planned_at,
        started_at=utcnow(),
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def _finish_with_outcome(db: Session, run: TaskRun, outcome: RefreshOutcome) -> None:
    """按刷新结果补全任务记录。"""
    run.status = _STATUS_MAP.get(outcome.status, TaskRunStatus.failed.value)
    run.added = outcome.added
    run.updated = outcome.updated
    run.removed = outcome.removed
    run.duplicate = outcome.duplicate
    run.failed = outcome.failed
    run.node_count = outcome.node_count
    run.duration_ms = outcome.duration_ms
    run.message = _clip(outcome.message, MAX_MESSAGE_LENGTH)
    run.error = _clip(redact_text(outcome.error or ""), MAX_ERROR_LENGTH)
    run.finished_at = utcnow()
    try:
        db.add(run)
        db.commit()
    except Exception:  # noqa: BLE001 - 记录日志失败不应影响刷新结果
        db.rollback()
        logger.warning("写入任务执行结果失败：任务 id=%s", run.id)


def _finish_with_error(db: Session, run: TaskRun, exc: BaseException) -> None:
    """刷新过程抛出未预期异常时，把任务标记为失败（错误摘要已脱敏）。"""
    try:
        db.rollback()
        run.status = TaskRunStatus.failed.value
        run.message = "任务执行失败，详细原因见错误摘要"
        run.error = _clip(redact_text(safe_error_message(exc)), MAX_ERROR_LENGTH)
        run.finished_at = utcnow()
        db.add(run)
        db.commit()
    except Exception:  # noqa: BLE001
        db.rollback()
        logger.warning("写入任务失败状态时出错：任务 id=%s", run.id)


def _maybe_regenerate_config(
    db: Session,
    settings: Settings | None,
    outcome: RefreshOutcome,
) -> None:
    """刷新成功后按策略自动重新生成配置，并把结果追加到刷新摘要。

    自动生成失败不会改变刷新的状态；关闭该功能时也不追加任何提示。
    """
    if settings is None:
        return
    try:
        regeneration = config_generation_service.regenerate_after_refresh(db, settings, outcome)
    except Exception as exc:  # noqa: BLE001 - 自动生成不能影响刷新结果
        logger.warning("自动重新生成配置出现未预期错误：%s", safe_error_message(exc))
        regeneration = config_generation_service.RegenerationOutcome(
            status=config_generation_service.STATUS_FAILED,
            message="配置生成失败：未预期错误，已保留上一份配置",
        )

    if not regeneration.applied:
        return
    outcome.message = (
        f"{outcome.message}；{regeneration.message}"
        if outcome.message
        else regeneration.message
    )


def _record_skipped(
    db: Session,
    subscription: Subscription,
    *,
    planned_at: datetime | None,
    trigger: str = TaskTrigger.scheduled.value,
) -> TaskRun | None:
    """记录一次"没有真正执行"的调度（例如同一订阅正在手动刷新）。"""
    now = utcnow()
    run = TaskRun(
        task_type=TaskType.subscription_refresh.value,
        subscription_id=subscription.id,
        subscription_name=subscription.name,
        trigger=trigger,
        status=TaskRunStatus.skipped.value,
        planned_at=planned_at,
        started_at=now,
        finished_at=now,
        duration_ms=0,
        message=SKIPPED_MESSAGE,
    )
    try:
        db.add(run)
        db.commit()
        db.refresh(run)
        return run
    except Exception:  # noqa: BLE001
        db.rollback()
        logger.warning("写入跳过记录失败：订阅 id=%s", subscription.id)
        return None


# --------------------------------------------------------------------------- #
# 刷新入口（手动 / 定时共用同一业务逻辑）
# --------------------------------------------------------------------------- #

def run_manual_refresh(
    db: Session,
    subscription: Subscription,
    fetcher,
    *,
    settings: Settings | None = None,
) -> RefreshOutcome:
    """手动刷新订阅，并记录一条 ``trigger=manual`` 的任务日志。

    与定时刷新共用同一把互斥锁：同一订阅正在刷新时立即抛出 409，
    并且**不会**留下多余的任务记录。
    """
    with subscription_refresh_lock(subscription.id):
        run = _begin_run(db, subscription, trigger=TaskTrigger.manual.value)
        try:
            outcome = subscription_service.refresh_subscription_locked(db, subscription, fetcher)
        except Exception as exc:  # noqa: BLE001 - 记录后再向上抛出，保持原错误语义
            _finish_with_error(db, run, exc)
            raise
        _maybe_regenerate_config(db, settings, outcome)
        _finish_with_outcome(db, run, outcome)
        return outcome


def run_scheduled_refresh(
    db: Session,
    subscription: Subscription,
    fetcher,
    *,
    planned_at: datetime | None = None,
    settings: Settings | None = None,
) -> RefreshOutcome | None:
    """执行一次定时刷新。

    拿不到锁（同一订阅正在手动或其他任务刷新）时记录一条 ``skipped`` 日志并返回
    ``None``；刷新失败仍然沿用既有失败保护：不会清空节点或来源关系。
    """
    try:
        with subscription_refresh_lock(subscription.id):
            run = _begin_run(
                db, subscription, trigger=TaskTrigger.scheduled.value, planned_at=planned_at
            )
            try:
                outcome = subscription_service.refresh_subscription_locked(
                    db, subscription, fetcher
                )
            except Exception as exc:  # noqa: BLE001
                _finish_with_error(db, run, exc)
                raise
            _maybe_regenerate_config(db, settings, outcome)
            _finish_with_outcome(db, run, outcome)
            return outcome
    except ConflictError:
        logger.info("定时刷新跳过（该订阅正在刷新中）：订阅 id=%s", subscription.id)
        _record_skipped(db, subscription, planned_at=planned_at)
        return None


# --------------------------------------------------------------------------- #
# 自动刷新计划
# --------------------------------------------------------------------------- #

def set_subscription_schedule(
    db: Session,
    subscription: Subscription,
    *,
    enabled: bool,
    interval_minutes: int | None = None,
    min_interval_minutes: int,
    max_interval_minutes: int,
    now: datetime | None = None,
) -> Subscription:
    """启用/停用自动刷新，或修改刷新周期。"""
    moment = now or utcnow()

    if interval_minutes is not None:
        if not min_interval_minutes <= interval_minutes <= max_interval_minutes:
            raise ValidationError(
                f"自动刷新周期必须在 {min_interval_minutes} 到 {max_interval_minutes} 分钟之间"
            )
        subscription.auto_refresh_interval_minutes = interval_minutes

    if enabled:
        interval = subscription.auto_refresh_interval_minutes
        if interval is None:
            raise ValidationError("启用自动刷新需要指定刷新周期（分钟）")
        subscription.auto_refresh_enabled = True
        # 从"上次刷新时间"起算，避免重启或重新启用后立刻重复刷新
        base = as_utc(subscription.last_refresh_at) or moment
        subscription.next_refresh_at = base + timedelta(minutes=interval)
    else:
        subscription.auto_refresh_enabled = False
        subscription.next_refresh_at = None

    db.commit()
    db.refresh(subscription)
    return subscription


def reconcile_schedules(db: Session, *, now: datetime | None = None) -> int:
    """启动时对齐自动刷新计划。

    * 已启用但还没有计划时间的订阅：按"上次刷新 + 周期"补一个计划时间；
    * 已停用（含订阅本身被停用）却有计划时间的订阅：清空计划，避免产生无意义的任务。
    """
    moment = now or utcnow()

    stale = db.execute(
        update(Subscription)
        .where(
            or_(
                Subscription.enabled.is_(False),
                Subscription.auto_refresh_enabled.is_(False),
            ),
            Subscription.next_refresh_at.is_not(None),
        )
        .values(next_refresh_at=None)
    ).rowcount or 0

    pending = list(
        db.scalars(
            select(Subscription).where(
                Subscription.enabled.is_(True),
                Subscription.auto_refresh_enabled.is_(True),
                Subscription.auto_refresh_interval_minutes.is_not(None),
                Subscription.next_refresh_at.is_(None),
            )
        )
    )
    for subscription in pending:
        interval = subscription.auto_refresh_interval_minutes or 0
        base = as_utc(subscription.last_refresh_at) or moment
        subscription.next_refresh_at = base + timedelta(minutes=interval)

    db.commit()
    if stale or pending:
        logger.info("自动刷新计划已对齐：清空 %s 条，补充 %s 条", stale, len(pending))
    return len(pending)


def claim_due_subscriptions(
    db: Session,
    *,
    batch_size: int = 20,
    now: datetime | None = None,
) -> list[ClaimedSubscription]:
    """认领已经到期的定时任务。

    认领用"条件更新"完成：``UPDATE ... WHERE id = ? AND next_refresh_at = 观察值``，
    只有 ``rowcount == 1`` 才算认领成功。这样即使调度器重复轮询、
    或两个进程同时看到同一批到期任务，也只有一方能推进计划时间，
    不会重复执行。
    """
    moment = now or utcnow()
    rows = db.execute(
        select(
            Subscription.id,
            Subscription.next_refresh_at,
            Subscription.auto_refresh_interval_minutes,
        )
        .where(
            Subscription.enabled.is_(True),
            Subscription.auto_refresh_enabled.is_(True),
            Subscription.auto_refresh_interval_minutes.is_not(None),
            Subscription.next_refresh_at.is_not(None),
            Subscription.next_refresh_at <= moment,
        )
        .order_by(Subscription.next_refresh_at)
        .limit(batch_size)
    ).all()

    claimed: list[ClaimedSubscription] = []
    for subscription_id, planned_at, interval_minutes in rows:
        planned = as_utc(planned_at) or moment
        next_run = planned + timedelta(minutes=interval_minutes or 0)
        if next_run <= moment:
            # 调度器停顿过久（停机 / 阻塞）：对齐到"当前 + 周期"，避免连续补跑
            next_run = moment + timedelta(minutes=interval_minutes or 0)

        result = db.execute(
            update(Subscription)
            .where(
                Subscription.id == subscription_id,
                Subscription.next_refresh_at == planned_at,
            )
            .values(next_refresh_at=next_run)
        )
        if result.rowcount == 1:
            claimed.append(ClaimedSubscription(subscription_id=subscription_id, planned_at=planned))

    db.commit()
    return claimed


# --------------------------------------------------------------------------- #
# 重启恢复与保留策略
# --------------------------------------------------------------------------- #

def recover_stale_runs(
    db: Session,
    *,
    timeout_seconds: float,
    now: datetime | None = None,
) -> int:
    """把"运行中"且明显超时的记录标记为失败。

    进程被强杀时来不及写完成状态，会留下 ``finished_at IS NULL`` 的记录。
    这里以 :func:`utcnow` 之前的 ``timeout_seconds`` 为界做恢复：
    只有超过阈值仍未结束的记录才会被判定为中断，不会误伤正在执行的任务。
    """
    moment = now or utcnow()
    cutoff = moment - timedelta(seconds=max(timeout_seconds, 1.0))
    runs = list(
        db.scalars(
            select(TaskRun).where(
                TaskRun.finished_at.is_(None),
                TaskRun.started_at < cutoff,
            )
        )
    )
    for run in runs:
        run.status = TaskRunStatus.failed.value
        run.finished_at = moment
        run.message = INTERRUPTED_MESSAGE
        run.error = INTERRUPTED_MESSAGE
    if runs:
        db.commit()
        logger.warning("发现 %s 条被中断的任务记录，已标记为失败", len(runs))
    return len(runs)


def cleanup_task_runs(
    db: Session,
    *,
    retention_days: int,
    max_rows: int,
    now: datetime | None = None,
) -> int:
    """按"天数 + 条数"双重上限清理历史任务日志。

    正在执行的任务记录永远不会被清理。
    """
    moment = now or utcnow()
    removed = 0

    if retention_days > 0:
        cutoff = moment - timedelta(days=retention_days)
        result = db.execute(
            delete(TaskRun).where(
                TaskRun.finished_at.is_not(None),
                TaskRun.finished_at < cutoff,
            )
        )
        removed += result.rowcount or 0

    if max_rows > 0:
        keep_ids = set(
            db.scalars(select(TaskRun.id).order_by(TaskRun.id.desc()).limit(max_rows)).all()
        )
        for chunk in iter_chunks(
            db.scalars(
                select(TaskRun.id).where(TaskRun.status != TaskRunStatus.running.value)
            ).all()
        ):
            stale = [run_id for run_id in chunk if run_id not in keep_ids]
            if not stale:
                continue
            result = db.execute(
                delete(TaskRun).where(
                    TaskRun.id.in_(stale),
                    TaskRun.status != TaskRunStatus.running.value,
                )
            )
            removed += result.rowcount or 0

    db.commit()
    return removed


# --------------------------------------------------------------------------- #
# 查询
# --------------------------------------------------------------------------- #

def get_task_run(db: Session, run_id: int) -> TaskRun:
    run = db.get(TaskRun, run_id)
    if run is None:
        raise NotFoundError("任务记录不存在")
    return run


def list_task_runs(
    db: Session,
    *,
    page: int = 1,
    page_size: int = 20,
    status: str | None = None,
    subscription_id: int | None = None,
    task_type: str | None = None,
    started_after: datetime | None = None,
    started_before: datetime | None = None,
) -> tuple[list[TaskRun], int]:
    conditions = []
    if status:
        conditions.append(TaskRun.status == status)
    if subscription_id is not None:
        conditions.append(TaskRun.subscription_id == subscription_id)
    if task_type:
        conditions.append(TaskRun.task_type == task_type)
    if started_after is not None:
        conditions.append(TaskRun.started_at >= started_after)
    if started_before is not None:
        conditions.append(TaskRun.started_at <= started_before)

    count_statement = select(func.count()).select_from(TaskRun)
    list_statement = select(TaskRun)
    for condition in conditions:
        count_statement = count_statement.where(condition)
        list_statement = list_statement.where(condition)

    total = db.scalar(count_statement) or 0
    items = list(
        db.scalars(
            list_statement.order_by(TaskRun.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return items, total


def task_status_counts(db: Session) -> dict[str, int]:
    rows = db.execute(select(TaskRun.status, func.count()).group_by(TaskRun.status)).all()
    return {status: count for status, count in rows}


def last_task_run(db: Session) -> TaskRun | None:
    return db.scalars(select(TaskRun).order_by(TaskRun.id.desc()).limit(1)).first()


def failed_runs_since(db: Session, since: datetime) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(TaskRun)
            .where(TaskRun.status == TaskRunStatus.failed.value, TaskRun.started_at >= since)
        )
        or 0
    )
