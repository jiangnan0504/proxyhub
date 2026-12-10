"""进程内后台任务执行器。

项目是单进程架构，不引入 Celery。安装/签发这类长任务通过线程执行，
状态全部落在 ``vps_operations``，前端轮询即可；进程重启时由
:func:`mark_interrupted` 把遗留的 running 记录标记为失败，避免界面一直转圈。

测试通过 :func:`set_inline` 切换成同步执行，便于断言。
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.mixins import utcnow
from app.models.vps import VpsOperation, VpsOperationStatus

logger = logging.getLogger(__name__)

_inline = False
_lock = threading.Lock()


def set_inline(value: bool) -> None:
    """仅用于测试：True 时同步执行任务。"""

    global _inline
    with _lock:
        _inline = value


def submit(func: Callable[[], None]) -> None:
    if _inline:
        func()
        return
    thread = threading.Thread(target=_guarded, args=(func,), name="vps-job", daemon=True)
    thread.start()


def _guarded(func: Callable[[], None]) -> None:
    try:
        func()
    except Exception:  # noqa: BLE001 - 任务内部已记录状态，这里只兜底日志
        logger.exception("VPS 后台任务异常退出")


def mark_interrupted(db: Session) -> int:
    """把上次进程遗留的 running 记录标记为失败。"""

    rows = db.scalars(
        select(VpsOperation).where(VpsOperation.status == VpsOperationStatus.running.value)
    ).all()
    if not rows:
        return 0
    now = utcnow()
    for row in rows:
        row.status = VpsOperationStatus.failed.value
        row.error = "服务重启，任务被中断，请重新执行"
        row.finished_at = now
    db.commit()
    return len(rows)