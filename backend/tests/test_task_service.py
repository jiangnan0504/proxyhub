"""任务服务测试：任务日志、状态映射、互斥、计划认领与保留策略。

不访问网络：所有刷新都通过测试桩抓取器完成。
"""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text

from app.models.mixins import utcnow
from app.models.node import Node
from app.models.subscription import Subscription
from app.models.task_run import TaskRun
from app.services import task_service
from app.services.errors import ConflictError, ValidationError
from app.services.refresh_lock import subscription_refresh_lock
from app.services.subscription_fetcher import FetchError

UUID_A = "11111111-1111-4111-8111-111111111111"
UUID_B = "22222222-2222-4222-8222-222222222222"

CONTENT = "\n".join(
    [
        f"vless://{UUID_A}@node-a.example.com:443?security=tls&type=ws&path=%2Fws#A节点",
        f"vless://{UUID_B}@node-b.example.com:8443?security=tls#B节点",
    ]
)
PARTIAL_CONTENT = CONTENT + "\n这不是一个节点链接"
JUNK_CONTENT = "这不是订阅内容，也没有任何链接"

TOKEN = "sec-token-abcdef1234567890"
SUBSCRIPTION_URL = f"https://sub.example.com/api/v1/client/subscribe?token={TOKEN}"


def create_subscription(client: TestClient, name: str = "任务测试机场") -> int:
    response = client.post("/api/subscriptions", json={"name": name, "url": SUBSCRIPTION_URL})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def load_subscription(session_factory, subscription_id: int) -> Subscription:
    with session_factory() as db:
        return db.get(Subscription, subscription_id)


def all_runs(session_factory) -> list[TaskRun]:
    with session_factory() as db:
        return list(db.scalars(select(TaskRun).order_by(TaskRun.id)))


def node_total(session_factory) -> int:
    with session_factory() as db:
        return db.scalar(select(func.count()).select_from(Node)) or 0


# --------------------------------------------------------------------------- #
# 任务日志与状态
# --------------------------------------------------------------------------- #

def test_manual_refresh_records_success_task_run(client, session_factory, fetcher_stub) -> None:
    subscription_id = create_subscription(client)
    fetcher_stub.queue_content(CONTENT)

    with session_factory() as db:
        subscription = db.get(Subscription, subscription_id)
        outcome = task_service.run_manual_refresh(db, subscription, fetcher_stub)

    assert outcome.status == "success"
    runs = all_runs(session_factory)
    assert len(runs) == 1
    run = runs[0]
    assert run.trigger == "manual"
    assert run.status == "success"
    assert run.task_type == "subscription_refresh"
    assert run.subscription_id == subscription_id
    assert run.subscription_name == "任务测试机场"
    assert (run.added, run.updated, run.removed) == (2, 0, 0)
    assert run.node_count == 2
    assert run.planned_at is None
    assert run.finished_at is not None
    assert run.duration_ms is not None and run.duration_ms >= 0


def test_manual_refresh_failure_records_redacted_error(client, session_factory, fetcher_stub) -> None:
    subscription_id = create_subscription(client)
    fetcher_stub.queue_error(
        FetchError("http_status", f"订阅服务器返回 HTTP 500（{SUBSCRIPTION_URL}）")
    )

    with session_factory() as db:
        subscription = db.get(Subscription, subscription_id)
        outcome = task_service.run_manual_refresh(db, subscription, fetcher_stub)

    assert outcome.status == "failed"
    run = all_runs(session_factory)[0]
    assert run.status == "failed"
    assert run.error is not None
    assert TOKEN not in run.error
    assert SUBSCRIPTION_URL not in run.error


def test_empty_content_is_distinguishable_from_failure(client, session_factory, fetcher_stub) -> None:
    subscription_id = create_subscription(client)
    fetcher_stub.queue_content(CONTENT)
    with session_factory() as db:
        task_service.run_manual_refresh(db, db.get(Subscription, subscription_id), fetcher_stub)

    fetcher_stub.queue_content("\n\n")
    with session_factory() as db:
        outcome = task_service.run_manual_refresh(db, db.get(Subscription, subscription_id), fetcher_stub)
    assert outcome.status == "empty"

    fetcher_stub.queue_content(JUNK_CONTENT)
    with session_factory() as db:
        outcome = task_service.run_manual_refresh(db, db.get(Subscription, subscription_id), fetcher_stub)
    assert outcome.status == "failed"

    statuses = [run.status for run in all_runs(session_factory)]
    assert statuses == ["success", "empty", "failed"]
    # 有效空订阅与失败都不会清空原有节点
    assert node_total(session_factory) == 2


def test_partial_refresh_records_partial_status(client, session_factory, fetcher_stub) -> None:
    subscription_id = create_subscription(client)
    fetcher_stub.queue_content(PARTIAL_CONTENT)
    with session_factory() as db:
        outcome = task_service.run_manual_refresh(db, db.get(Subscription, subscription_id), fetcher_stub)

    assert outcome.status == "partial"
    run = all_runs(session_factory)[0]
    assert run.status == "partial"
    assert run.failed >= 1
    assert run.node_count == 2


def test_task_log_never_contains_url_or_credentials(client, session_factory, fetcher_stub) -> None:
    subscription_id = create_subscription(client)
    fetcher_stub.queue_content(PARTIAL_CONTENT)
    with session_factory() as db:
        task_service.run_manual_refresh(db, db.get(Subscription, subscription_id), fetcher_stub)

    with session_factory() as db:
        rows = db.execute(
            text(
                "SELECT task_type, subscription_name, trigger, status, message, error FROM task_runs"
            )
        ).all()
    blob = json.dumps([list(row) for row in rows], ensure_ascii=False)
    assert TOKEN not in blob
    assert UUID_A not in blob
    assert UUID_B not in blob


# --------------------------------------------------------------------------- #
# 互斥
# --------------------------------------------------------------------------- #

def test_manual_refresh_is_rejected_while_lock_is_held(client, session_factory, fetcher_stub) -> None:
    subscription_id = create_subscription(client)
    with session_factory() as db:
        subscription = db.get(Subscription, subscription_id)
        with subscription_refresh_lock(subscription_id):
            with pytest.raises(ConflictError):
                task_service.run_manual_refresh(db, subscription, fetcher_stub)

    # 被拒绝的请求不会留下任何任务记录
    assert all_runs(session_factory) == []


def test_scheduled_refresh_records_skipped_when_lock_is_held(client, session_factory, fetcher_stub) -> None:
    subscription_id = create_subscription(client)
    planned = utcnow()

    with session_factory() as db:
        subscription = db.get(Subscription, subscription_id)
        with subscription_refresh_lock(subscription_id):
            outcome = task_service.run_scheduled_refresh(
                db, subscription, fetcher_stub, planned_at=planned
            )

    assert outcome is None
    runs = all_runs(session_factory)
    assert len(runs) == 1
    assert runs[0].status == "skipped"
    assert runs[0].trigger == "scheduled"
    assert runs[0].started_at is not None


def test_scheduled_refresh_records_success(client, session_factory, fetcher_stub) -> None:
    subscription_id = create_subscription(client)
    fetcher_stub.queue_content(CONTENT)
    planned = utcnow()

    with session_factory() as db:
        outcome = task_service.run_scheduled_refresh(
            db, db.get(Subscription, subscription_id), fetcher_stub, planned_at=planned
        )

    assert outcome is not None and outcome.status == "success"
    run = all_runs(session_factory)[0]
    assert run.trigger == "scheduled"
    assert run.status == "success"
    assert run.planned_at is not None


# --------------------------------------------------------------------------- #
# 计划
# --------------------------------------------------------------------------- #

def test_set_subscription_schedule_enable_and_disable(client, session_factory, settings) -> None:
    subscription_id = create_subscription(client)
    with session_factory() as db:
        subscription = db.get(Subscription, subscription_id)
        task_service.set_subscription_schedule(
            db,
            subscription,
            enabled=True,
            interval_minutes=30,
            min_interval_minutes=settings.min_auto_refresh_interval_minutes,
            max_interval_minutes=settings.max_auto_refresh_interval_minutes,
        )
        assert subscription.auto_refresh_enabled is True
        assert subscription.auto_refresh_interval_minutes == 30
        assert subscription.next_refresh_at is not None

        task_service.set_subscription_schedule(
            db,
            subscription,
            enabled=False,
            min_interval_minutes=settings.min_auto_refresh_interval_minutes,
            max_interval_minutes=settings.max_auto_refresh_interval_minutes,
        )
        assert subscription.auto_refresh_enabled is False
        assert subscription.next_refresh_at is None


def test_set_subscription_schedule_validates_interval(client, session_factory, settings) -> None:
    subscription_id = create_subscription(client)
    with session_factory() as db:
        subscription = db.get(Subscription, subscription_id)
        with pytest.raises(ValidationError):
            task_service.set_subscription_schedule(
                db,
                subscription,
                enabled=True,
                interval_minutes=None,
                min_interval_minutes=settings.min_auto_refresh_interval_minutes,
                max_interval_minutes=settings.max_auto_refresh_interval_minutes,
            )
        with pytest.raises(ValidationError):
            task_service.set_subscription_schedule(
                db,
                subscription,
                enabled=True,
                interval_minutes=settings.max_auto_refresh_interval_minutes + 1,
                min_interval_minutes=settings.min_auto_refresh_interval_minutes,
                max_interval_minutes=settings.max_auto_refresh_interval_minutes,
            )


def test_claim_due_subscriptions_only_once(client, session_factory, settings) -> None:
    subscription_id = create_subscription(client)
    with session_factory() as db:
        subscription = db.get(Subscription, subscription_id)
        task_service.set_subscription_schedule(
            db,
            subscription,
            enabled=True,
            interval_minutes=5,
            min_interval_minutes=settings.min_auto_refresh_interval_minutes,
            max_interval_minutes=settings.max_auto_refresh_interval_minutes,
        )
        # 把计划时间人为提前，模拟"已经到期"
        subscription.next_refresh_at = utcnow() - timedelta(minutes=1)
        db.commit()

    with session_factory() as db:
        first = task_service.claim_due_subscriptions(db, batch_size=10)
        second = task_service.claim_due_subscriptions(db, batch_size=10)

    assert [item.subscription_id for item in first] == [subscription_id]
    assert second == []
    assert first[0].planned_at is not None


def test_claim_skips_disabled_and_future_subscriptions(client, session_factory, settings) -> None:
    disabled_id = create_subscription(client, "未启用自动刷新")
    future_id = create_subscription(client, "计划在未来")
    with session_factory() as db:
        task_service.set_subscription_schedule(
            db,
            db.get(Subscription, future_id),
            enabled=True,
            interval_minutes=60,
            min_interval_minutes=settings.min_auto_refresh_interval_minutes,
            max_interval_minutes=settings.max_auto_refresh_interval_minutes,
        )
        pending = db.get(Subscription, disabled_id)
        pending.auto_refresh_enabled = False
        pending.next_refresh_at = utcnow() - timedelta(minutes=1)
        db.commit()

    with session_factory() as db:
        claimed = task_service.claim_due_subscriptions(db, batch_size=10)
    assert claimed == []


def test_reconcile_schedules_backfills_and_clears(client, session_factory) -> None:
    backfill_id = create_subscription(client, "待补计划")
    clear_id = create_subscription(client, "待清计划")
    with session_factory() as db:
        backfill = db.get(Subscription, backfill_id)
        backfill.auto_refresh_enabled = True
        backfill.auto_refresh_interval_minutes = 15
        backfill.next_refresh_at = None

        stale = db.get(Subscription, clear_id)
        stale.auto_refresh_enabled = True
        stale.auto_refresh_interval_minutes = 15
        stale.next_refresh_at = utcnow()
        stale.enabled = False
        db.commit()

    with session_factory() as db:
        assert task_service.reconcile_schedules(db) == 1

    with session_factory() as db:
        assert db.get(Subscription, backfill_id).next_refresh_at is not None
        assert db.get(Subscription, clear_id).next_refresh_at is None


# --------------------------------------------------------------------------- #
# 恢复与保留
# --------------------------------------------------------------------------- #

def _insert_run(db, *, status: str, started_delta: timedelta, finished_delta: timedelta | None) -> int:
    now = utcnow()
    run = TaskRun(
        task_type="subscription_refresh",
        subscription_name="历史记录",
        trigger="scheduled",
        status=status,
        started_at=now + started_delta,
        finished_at=None if finished_delta is None else now + finished_delta,
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run.id


def test_recover_stale_runs_marks_interrupted(session_factory) -> None:
    with session_factory() as db:
        stale_id = _insert_run(db, status="running", started_delta=timedelta(hours=-2), finished_delta=None)
        fresh_id = _insert_run(db, status="running", started_delta=timedelta(seconds=-5), finished_delta=None)

    with session_factory() as db:
        assert task_service.recover_stale_runs(db, timeout_seconds=300) == 1

    with session_factory() as db:
        stale = db.get(TaskRun, stale_id)
        fresh = db.get(TaskRun, fresh_id)
        assert stale.status == "failed"
        assert stale.finished_at is not None
        assert stale.error
        assert fresh.status == "running"
        assert fresh.finished_at is None


def test_cleanup_task_runs_by_age_and_rows(session_factory) -> None:
    with session_factory() as db:
        old_id = _insert_run(db, status="success", started_delta=timedelta(days=-40), finished_delta=timedelta(days=-40))
        recent_ids = [
            _insert_run(
                db, status="success", started_delta=timedelta(days=-offset), finished_delta=timedelta(days=-offset)
            )
            for offset in range(1, 6)
        ]
        running_id = _insert_run(db, status="running", started_delta=timedelta(seconds=-1), finished_delta=None)

    with session_factory() as db:
        removed = task_service.cleanup_task_runs(db, retention_days=30, max_rows=2)
    # 1 条超过保留天数 + 4 条超过最大条数（正在执行的记录不参与计数）
    assert removed == 5

    remaining = {run.id for run in all_runs(session_factory)}
    assert len(remaining) == 2
    assert old_id not in remaining
    assert running_id in remaining  # 正在执行的任务永远不会被清理
    assert len(remaining & set(recent_ids)) == 1