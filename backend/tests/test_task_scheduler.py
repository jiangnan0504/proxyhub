"""订阅自动刷新调度器测试。

覆盖：到点执行、未启用/未到期不执行、多任务同时到期不重复、
连续轮询幂等、失败保护、真实后台线程调度周期、重启恢复与单进程模式声明。

除最后一个用例会启动真实调度线程外，其余用例都直接调用 ``tick()`` 做确定性验证；
所有抓取都走测试桩，不访问网络。
"""

from __future__ import annotations

import time
from datetime import timedelta

import pytest
from sqlalchemy import func, select

from app.models.mixins import utcnow
from app.models.node import Node
from app.models.subscription import Subscription
from app.models.task_run import TaskRun
from app.scheduler import SCHEDULER_MODE, SubscriptionScheduler
from app.services.subscription_fetcher import FetchError, FetchResult

UUID_A = "11111111-1111-4111-8111-111111111111"
UUID_B = "22222222-2222-4222-8222-222222222222"

CONTENT = "\n".join(
    [
        f"vless://{UUID_A}@node-a.example.com:443?security=tls&type=ws&path=%2Fws#A节点",
        f"vless://{UUID_B}@node-b.example.com:8443?security=tls#B节点",
    ]
)


class StubFetcher:
    """按队列返回预设内容；不访问网络。"""

    def __init__(self, responses: list[object] | None = None) -> None:
        self.responses: list[object] = list(responses or [])
        self.calls: list[str] = []

    def push(self, content: str) -> None:
        self.responses.append(
            FetchResult(
                content=content,
                status_code=200,
                content_type="text/plain; charset=utf-8",
                masked_url="https://sub.example.com/***",
                redirects=0,
                bytes_read=len(content.encode("utf-8")),
            )
        )

    def push_error(self, error: Exception) -> None:
        self.responses.append(error)

    def fetch(self, url: str):
        self.calls.append(url)
        if not self.responses:
            raise AssertionError("StubFetcher 没有预设响应")
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


@pytest.fixture
def scheduler_settings(settings):
    """测试用配置：轮询很快、单任务超时较短。"""
    return settings.model_copy(
        update={
            "scheduler_enabled": True,
            "scheduler_poll_seconds": 0.05,
            "scheduler_tick_timeout_seconds": 5.0,
            "scheduler_batch_size": 10,
        }
    )


def make_scheduler(scheduler_settings, session_factory, stub: StubFetcher) -> SubscriptionScheduler:
    return SubscriptionScheduler(
        scheduler_settings,
        session_factory=session_factory,
        fetcher_factory=lambda: stub,
    )


def create_subscription(client, name: str = "调度测试机场") -> int:
    response = client.post(
        "/api/subscriptions",
        json={"name": name, "url": f"https://sub.example.com/sub/{name}"},
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def make_due(session_factory, subscription_id: int, *, interval: int = 5, enabled: bool = True) -> None:
    with session_factory() as db:
        subscription = db.get(Subscription, subscription_id)
        subscription.enabled = enabled
        subscription.auto_refresh_enabled = True
        subscription.auto_refresh_interval_minutes = interval
        subscription.next_refresh_at = utcnow() - timedelta(minutes=1)
        db.commit()


def runs(session_factory) -> list[TaskRun]:
    with session_factory() as db:
        return list(db.scalars(select(TaskRun).order_by(TaskRun.id)))


def node_total(session_factory) -> int:
    with session_factory() as db:
        return db.scalar(select(func.count()).select_from(Node)) or 0


# --------------------------------------------------------------------------- #
# 确定性轮询
# --------------------------------------------------------------------------- #

def test_tick_executes_due_subscription(client, session_factory, scheduler_settings) -> None:
    subscription_id = create_subscription(client)
    make_due(session_factory, subscription_id)
    stub = StubFetcher()
    stub.push(CONTENT)
    scheduler = make_scheduler(scheduler_settings, session_factory, stub)

    claimed = scheduler.tick()

    assert [item.subscription_id for item in claimed] == [subscription_id]
    assert len(stub.calls) == 1
    records = runs(session_factory)
    assert len(records) == 1
    assert records[0].trigger == "scheduled"
    assert records[0].status == "success"
    assert records[0].planned_at is not None
    assert node_total(session_factory) == 2

    # 计划时间已经推进到未来，因此下一次轮询不会再执行
    with session_factory() as db:
        assert db.get(Subscription, subscription_id).next_refresh_at is not None
    assert scheduler.tick() == []


def test_tick_skips_disabled_and_future_subscriptions(client, session_factory, scheduler_settings) -> None:
    disabled_id = create_subscription(client, "订阅被停用")
    future_id = create_subscription(client, "计划在未来")
    make_due(session_factory, disabled_id, enabled=False)
    with session_factory() as db:
        future = db.get(Subscription, future_id)
        future.auto_refresh_enabled = True
        future.auto_refresh_interval_minutes = 60
        future.next_refresh_at = utcnow() + timedelta(minutes=30)
        db.commit()

    stub = StubFetcher()
    scheduler = make_scheduler(scheduler_settings, session_factory, stub)

    assert scheduler.tick() == []
    assert stub.calls == []
    assert runs(session_factory) == []


def test_two_due_subscriptions_run_once_each(client, session_factory, scheduler_settings) -> None:
    first = create_subscription(client, "机场一")
    second = create_subscription(client, "机场二")
    make_due(session_factory, first)
    make_due(session_factory, second)

    stub = StubFetcher()
    stub.push(CONTENT)
    stub.push(CONTENT)
    scheduler = make_scheduler(scheduler_settings, session_factory, stub)

    claimed = scheduler.tick()
    assert sorted(item.subscription_id for item in claimed) == sorted([first, second])

    records = runs(session_factory)
    assert len(records) == 2
    assert {record.subscription_id for record in records} == {first, second}
    assert all(record.status == "success" for record in records)

    # 再次轮询不会重复执行
    assert scheduler.tick() == []
    assert len(runs(session_factory)) == 2


def test_failed_scheduled_refresh_keeps_existing_nodes(client, session_factory, scheduler_settings) -> None:
    subscription_id = create_subscription(client)
    make_due(session_factory, subscription_id)

    stub = StubFetcher()
    stub.push(CONTENT)
    scheduler = make_scheduler(scheduler_settings, session_factory, stub)
    scheduler.tick()
    assert node_total(session_factory) == 2

    # 下一次刷新失败：节点与来源关系必须保留，任务日志记录失败
    with session_factory() as db:
        subscription = db.get(Subscription, subscription_id)
        subscription.next_refresh_at = utcnow() - timedelta(minutes=1)
        db.commit()
    stub.push_error(FetchError("http_status", "订阅服务器返回 HTTP 503"))

    scheduler.tick()

    records = runs(session_factory)
    assert [record.status for record in records] == ["success", "failed"]
    assert node_total(session_factory) == 2
    assert records[1].error


# --------------------------------------------------------------------------- #
# 真实后台线程
# --------------------------------------------------------------------------- #

def test_scheduler_thread_completes_a_real_cycle(client, session_factory, scheduler_settings) -> None:
    subscription_id = create_subscription(client)
    make_due(session_factory, subscription_id)
    stub = StubFetcher()
    stub.push(CONTENT)
    scheduler = make_scheduler(scheduler_settings, session_factory, stub)

    scheduler.start()
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if runs(session_factory):
                break
            time.sleep(0.05)
        else:
            pytest.fail("调度线程没有在预期时间内执行到期任务")
    finally:
        scheduler.stop()

    assert not scheduler.is_running
    records = runs(session_factory)
    assert len(records) == 1
    assert records[0].status == "success"
    assert records[0].trigger == "scheduled"
    assert node_total(session_factory) == 2
    assert scheduler.status().last_tick_at is not None


# --------------------------------------------------------------------------- #
# 重启恢复与模式声明
# --------------------------------------------------------------------------- #

def test_startup_recovers_interrupted_runs_and_backfills_schedule(
    client, session_factory, scheduler_settings
) -> None:
    subscription_id = create_subscription(client)
    with session_factory() as db:
        subscription = db.get(Subscription, subscription_id)
        subscription.auto_refresh_enabled = True
        subscription.auto_refresh_interval_minutes = 60
        subscription.next_refresh_at = None
        db.add(
            TaskRun(
                task_type="subscription_refresh",
                subscription_id=subscription_id,
                subscription_name="机场",
                trigger="scheduled",
                status="running",
                started_at=utcnow() - timedelta(hours=2),
            )
        )
        db.commit()

    slow_settings = scheduler_settings.model_copy(update={"scheduler_poll_seconds": 3600.0})
    scheduler = make_scheduler(slow_settings, session_factory, StubFetcher())
    scheduler.start()
    scheduler.stop()

    records = runs(session_factory)
    assert len(records) == 1
    assert records[0].status == "failed"
    assert records[0].finished_at is not None

    with session_factory() as db:
        assert db.get(Subscription, subscription_id).next_refresh_at is not None


def test_status_reports_single_process_mode(scheduler_settings, session_factory) -> None:
    scheduler = make_scheduler(scheduler_settings, session_factory, StubFetcher())
    status = scheduler.status()

    assert status.mode == SCHEDULER_MODE == "single-process"
    assert status.enabled is True
    assert status.running is False
    assert status.pid is None
    assert "--workers" in status.note


def test_stop_without_start_is_safe(scheduler_settings, session_factory) -> None:
    """未启动或重复停止都不应抛异常（lifespan 的 finally 会无条件调用 stop）。"""
    scheduler = make_scheduler(scheduler_settings, session_factory, StubFetcher())
    scheduler.stop()
    scheduler.stop()
    assert not scheduler.is_running