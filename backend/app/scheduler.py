"""进程内后台任务调度器（第四阶段 B / D）。

实现方式：一个后台线程按固定间隔轮询数据库里"已到期"的计划。
没有引入 APScheduler / Celery 等外部依赖，因为当前只有两类周期任务：

* ``subscription_refresh``：刷新机场订阅（第四阶段 B）；
* ``ddns_sync``：把 DDNS 记录同步到当前公网地址（第四阶段 D）。

**单进程限制（重要）**：
调度线程与互斥锁（:mod:`app.services.refresh_lock`）都只作用于当前后端进程。
系统因此只支持单进程运行：``docker-entrypoint.sh`` 启动的 uvicorn 没有 ``--workers``
参数，即单进程；请勿改为多 worker 或多副本，否则同一任务可能被多个进程重复调度。
这一限制会同时出现在 ``/api/health`` 的 ``scheduler`` 字段与 README 中。

计划与执行记录都保存在数据库（``subscriptions.next_refresh_at``、
``ddns_records.next_sync_at`` 与 ``task_runs``），因此应用重启后能恢复计划、
也能看出上一次执行到哪一步。"认领任务"使用条件更新，同一个到期时间只会被成功推进一次，
重复轮询不会重复执行。
"""

from __future__ import annotations

import logging
import os
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.redaction import safe_error_message
from app.db.session import get_session_factory
from app.models.ddns_record import DdnsRecord
from app.models.mixins import utcnow
from app.models.subscription import Subscription
from app.services import ddns_service, task_service
from app.services.vps import certificate_manager, installer, jobs
from app.services.ddns.ip_source import get_ddns_probe_resolver
from app.services.subscription_fetcher import get_subscription_fetcher

logger = logging.getLogger(__name__)

SCHEDULER_MODE = "single-process"
SINGLE_PROCESS_NOTE = (
    "调度器与互斥锁只作用于当前后端进程。请勿使用 uvicorn --workers>1 "
    "或启动多个后端副本，否则同一订阅或 DDNS 记录可能被重复调度（本阶段不支持多进程部署）。"
)
CLEANUP_INTERVAL_SECONDS = 3600.0
CERT_CHECK_INTERVAL_SECONDS = 3600.0


@dataclass(frozen=True)
class SchedulerStatus:
    """调度器当前状态（用于 /api/health 与前端提示）。"""

    enabled: bool
    running: bool
    mode: str
    poll_seconds: float
    pid: int | None
    started_at: datetime | None
    last_tick_at: datetime | None
    note: str


@dataclass
class TickResult:
    """一次完整轮询认领到的任务。"""

    subscriptions: list[task_service.ClaimedSubscription] = field(default_factory=list)
    ddns: list[ddns_service.ClaimedDdnsRecord] = field(default_factory=list)


class SubscriptionScheduler:
    """订阅刷新与 DDNS 同步共用的调度器。

    ``session_factory``、``fetcher_factory`` 与 ``ddns_resolver_factory`` 可注入，
    便于测试直接调用 :meth:`tick` / :meth:`tick_all` 做确定性验证，
    而不必真的等待定时器。
    """

    def __init__(
        self,
        settings: Settings,
        *,
        session_factory: Callable[[], Session] | None = None,
        fetcher_factory: Callable[[], object] | None = None,
        ddns_resolver_factory: Callable[[], object] | None = None,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._settings = settings
        self._session_factory = session_factory or get_session_factory()
        self._fetcher_factory = fetcher_factory or get_subscription_fetcher
        self._ddns_resolver_factory = ddns_resolver_factory or get_ddns_probe_resolver
        self._clock = clock
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._started_at: datetime | None = None
        self._last_tick_at: datetime | None = None
        self._last_cleanup_at: datetime | None = None
        self._last_cert_check_at: datetime | None = None

    # ---- 生命周期 -------------------------------------------------------- #

    @property
    def poll_seconds(self) -> float:
        return max(float(self._settings.scheduler_poll_seconds), 0.05)

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """恢复计划、清理僵尸记录，然后启动轮询线程。"""
        if self.is_running:
            return
        self._stop.clear()
        self.prepare_startup()
        self._started_at = self._clock()
        self._thread = threading.Thread(target=self._loop, name="proxyhub-scheduler", daemon=True)
        self._thread.start()
        logger.info(
            "后台任务调度器已启动（进程=%s，轮询间隔=%.1fs，模式=%s）",
            os.getpid(),
            self.poll_seconds,
            SCHEDULER_MODE,
        )
        logger.info(SINGLE_PROCESS_NOTE)

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        thread = self._thread
        self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout)
        logger.info("后台任务调度器已停止")

    def status(self) -> SchedulerStatus:
        return SchedulerStatus(
            enabled=bool(self._settings.scheduler_enabled),
            running=self.is_running,
            mode=SCHEDULER_MODE,
            poll_seconds=self.poll_seconds,
            pid=os.getpid() if self._started_at else None,
            started_at=self._started_at,
            last_tick_at=self._last_tick_at,
            note=SINGLE_PROCESS_NOTE,
        )

    # ---- 轮询与执行 ------------------------------------------------------ #

    def _loop(self) -> None:
        while not self._stop.wait(self.poll_seconds):
            try:
                self.tick_all()
                self._maybe_monitor_certificates()
            except Exception:  # noqa: BLE001 - 单次轮询失败不能终止调度线程
                logger.exception("调度器轮询出现未预期错误")

    def _maybe_monitor_certificates(self) -> None:
        """每小时检查一次证书；实际 SSH 操作放到后台线程，避免阻塞轮询。"""

        if not self._settings.scheduler_enabled:
            return
        moment = self._clock()
        if self._last_cert_check_at is not None:
            elapsed = (moment - self._last_cert_check_at).total_seconds()
            if elapsed < CERT_CHECK_INTERVAL_SECONDS:
                return
        self._last_cert_check_at = moment
        jobs.submit(self._monitor_certificates_job)

    def _monitor_certificates_job(self) -> None:
        with self._session_scope() as db:
            for certificate in certificate_manager.list_certificates_for_monitor(db):
                try:
                    outcome = certificate_manager.check_certificate(db, certificate)
                except Exception as exc:  # noqa: BLE001 - 单张证书失败不影响其他证书
                    logger.warning(
                        "证书巡检失败：id=%s error=%s",
                        certificate.id,
                        type(exc).__name__,
                    )
                    continue
                if outcome.error:
                    continue
                try:
                    if outcome.needs_renewal:
                        logger.info("证书即将到期，开始自动续期：id=%s", certificate.id)
                        installer.start_renew(
                            db, certificate, scheduled=True, force=False
                        )
                    elif outcome.changed or outcome.needs_sync:
                        if certificate.provider == "external":
                            logger.info(
                                "外部证书发生变化，跳过自动同步：id=%s", certificate.id
                            )
                            continue
                        logger.info("证书指纹变化或上次同步失败，开始同步消费方：id=%s", certificate.id)
                        installer.start_sync(db, certificate)
                except Exception as exc:  # noqa: BLE001 - 任务冲突或远端失败均记录后继续
                    logger.warning(
                        "证书自动任务未启动：id=%s error=%s",
                        certificate.id,
                        type(exc).__name__,
                    )
    def _prepare_tick(self, db: Session, moment: datetime) -> None:
        """恢复中断记录、按需清理历史日志。"""
        task_service.recover_stale_runs(
            db,
            timeout_seconds=self._settings.scheduler_tick_timeout_seconds,
            now=moment,
        )
        if self._cleanup_due(moment):
            removed = task_service.cleanup_task_runs(
                db,
                retention_days=self._settings.task_log_retention_days,
                max_rows=self._settings.task_log_max_rows,
                now=moment,
            )
            self._last_cleanup_at = moment
            if removed:
                logger.info("任务日志清理完成：删除 %s 条历史记录", removed)

    def tick(self, *, now: datetime | None = None) -> list[task_service.ClaimedSubscription]:
        """只处理订阅刷新（保留既有行为，供既有测试与调用方使用）。"""
        self._last_tick_at = now or self._clock()
        with self._session_scope() as db:
            self._prepare_tick(db, self._last_tick_at)
            claimed = task_service.claim_due_subscriptions(
                db,
                batch_size=self._settings.scheduler_batch_size,
                now=self._last_tick_at,
            )

        for item in claimed:
            self._execute_subscription(item)
        return claimed

    def tick_all(self, *, now: datetime | None = None) -> TickResult:
        """完整轮询：订阅刷新 + DDNS 同步。

        到期任务在调度线程内**串行**执行，因此多个任务同时到期也不会互相干扰。
        """
        self._last_tick_at = now or self._clock()
        with self._session_scope() as db:
            self._prepare_tick(db, self._last_tick_at)
            claimed_subscriptions = task_service.claim_due_subscriptions(
                db,
                batch_size=self._settings.scheduler_batch_size,
                now=self._last_tick_at,
            )
            claimed_ddns = ddns_service.claim_due_ddns_records(
                db,
                batch_size=self._settings.scheduler_batch_size,
                now=self._last_tick_at,
            )

        for item in claimed_subscriptions:
            self._execute_subscription(item)
        for item in claimed_ddns:
            self._execute_ddns(item)
        return TickResult(subscriptions=claimed_subscriptions, ddns=claimed_ddns)

    def _execute_subscription(self, item: task_service.ClaimedSubscription) -> None:
        with self._session_scope() as db:
            subscription = db.get(Subscription, item.subscription_id)
            if subscription is None:
                logger.info("到期任务对应的订阅已被删除：订阅 id=%s", item.subscription_id)
                return

            fetcher = self._fetcher_factory()
            started = time.monotonic()
            try:
                task_service.run_scheduled_refresh(
                    db,
                    subscription,
                    fetcher,
                    planned_at=item.planned_at,
                    settings=self._settings,
                )
            except Exception:  # noqa: BLE001 - 已写入任务日志，这里只记录并继续
                logger.exception("定时刷新出现未预期错误：订阅 id=%s", item.subscription_id)

            elapsed = time.monotonic() - started
            if elapsed > self._settings.scheduler_tick_timeout_seconds:
                # 刷新本身受抓取总时长限制，正常情况下不会走到这里
                logger.warning(
                    "定时刷新耗时过长（%.1fs，订阅 id=%s），请检查订阅服务器与网络",
                    elapsed,
                    item.subscription_id,
                )

    def _execute_ddns(self, item: ddns_service.ClaimedDdnsRecord) -> None:
        with self._session_scope() as db:
            record = db.get(DdnsRecord, item.record_id)
            if record is None:
                logger.info("到期 DDNS 记录已被删除：id=%s", item.record_id)
                return

            resolver = self._ddns_resolver_factory()
            started = time.monotonic()
            try:
                ddns_service.run_scheduled_ddns_sync(
                    db, record, resolver, planned_at=item.planned_at
                )
            except Exception as exc:  # noqa: BLE001 - 已写入任务日志，这里只记录并继续
                # 不输出原始异常（可能被未来适配器带入令牌），只记录类型与脱敏摘要。
                logger.error(
                    "定时 DDNS 同步失败：id=%s type=%s error=%s",
                    item.record_id,
                    type(exc).__name__,
                    safe_error_message(exc),
                )

            elapsed = time.monotonic() - started
            if elapsed > self._settings.scheduler_tick_timeout_seconds:
                logger.warning(
                    "定时 DDNS 同步耗时过长（%.1fs，记录 id=%s），请检查探测地址与网络",
                    elapsed,
                    item.record_id,
                )

    # ---- 内部辅助 -------------------------------------------------------- #

    def prepare_startup(self) -> None:
        """启动时恢复：清理僵尸任务记录、对齐订阅与 DDNS 计划、清理历史日志。"""
        with self._session_scope() as db:
            recovered = task_service.recover_stale_runs(
                db, timeout_seconds=self._settings.scheduler_tick_timeout_seconds
            )
            scheduled = task_service.reconcile_schedules(db)
            ddns_scheduled = ddns_service.reconcile_ddns_schedules(db)
            removed = task_service.cleanup_task_runs(
                db,
                retention_days=self._settings.task_log_retention_days,
                max_rows=self._settings.task_log_max_rows,
            )
        self._last_cleanup_at = self._clock()
        if recovered:
            logger.warning("启动时恢复中断的任务记录：%s 条", recovered)
        if scheduled:
            logger.info("启动时补充自动刷新计划：%s 条", scheduled)
        if ddns_scheduled:
            logger.info("启动时补充 DDNS 同步计划：%s 条", ddns_scheduled)
        if removed:
            logger.info("启动时清理历史任务日志：%s 条", removed)

    def _cleanup_due(self, now: datetime) -> bool:
        if self._last_cleanup_at is None:
            return True
        return (now - self._last_cleanup_at).total_seconds() >= CLEANUP_INTERVAL_SECONDS

    @contextmanager
    def _session_scope(self) -> Iterator[Session]:
        session = self._session_factory()
        try:
            yield session
        finally:
            session.close()


# --------------------------------------------------------------------------- #
# 进程内单例
# --------------------------------------------------------------------------- #

_scheduler: SubscriptionScheduler | None = None
_scheduler_guard = threading.Lock()


def get_scheduler() -> SubscriptionScheduler | None:
    """返回进程内调度器实例（未启用时为 ``None``）。"""
    return _scheduler


def start_scheduler(settings: Settings | None = None) -> SubscriptionScheduler | None:
    """按配置启动调度器；已在运行时直接复用。"""
    global _scheduler
    resolved = settings or get_settings()
    if not resolved.scheduler_enabled:
        logger.info("后台任务调度器已禁用（PROXYHUB_SCHEDULER_ENABLED=false）")
        return None

    with _scheduler_guard:
        if _scheduler is not None and _scheduler.is_running:
            return _scheduler
        scheduler = SubscriptionScheduler(resolved)
        scheduler.start()
        _scheduler = scheduler
        return scheduler


def stop_scheduler() -> None:
    """停止并释放进程内调度器。"""
    global _scheduler
    with _scheduler_guard:
        if _scheduler is not None:
            _scheduler.stop()
            _scheduler = None


__all__ = [
    "SCHEDULER_MODE",
    "SINGLE_PROCESS_NOTE",
    "SchedulerStatus",
    "SubscriptionScheduler",
    "TickResult",
    "get_scheduler",
    "start_scheduler",
    "stop_scheduler",
]
