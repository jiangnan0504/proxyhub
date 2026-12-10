"""DDNS 与调度器集成测试（第四阶段 D）。

调度线程不启动，直接调用 ``tick_all()`` / ``prepare_startup()`` 做确定性验证。
"""

from __future__ import annotations

import logging
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.models.ddns_record import DdnsRecord
from app.models.mixins import utcnow
from app.models.task_run import TaskRun, TaskRunStatus, TaskType
from app.core.config import get_settings
from app.scheduler import SubscriptionScheduler
from app.services import ddns_service
from app.services.ddns.mock import mock_calls, reset_mock_calls
from app.services.refresh_lock import ddns_sync_lock


@pytest.fixture(autouse=True)
def _reset_mock() -> None:
    reset_mock_calls()


class _StubResolver:
    def __init__(self, ip: str = "203.0.113.10", error: Exception | None = None) -> None:
        self.ip = ip
        self.error = error

    def resolve(self, probe_url: str) -> str:
        if self.error is not None:
            raise self.error
        return self.ip


def _values(**overrides: object) -> dict:
    values = {
        "name": "home",
        "provider": "mock",
        "domain": "home.example.com",
        "record_type": "A",
        "ttl": 600,
        "enabled": True,
        "ip_source": "manual",
        "manual_ip": "203.0.113.10",
        "provider_config": {},
        "auto_sync_enabled": True,
        "sync_interval_minutes": 10,
    }
    values.update(overrides)
    return values


def _make_scheduler(session_factory, resolver: _StubResolver) -> SubscriptionScheduler:
    return SubscriptionScheduler(
        get_settings(),
        session_factory=session_factory,
        ddns_resolver_factory=lambda: resolver,
        clock=utcnow,
    )


def _make_due(session, settings, *, name: str, domain: str, **overrides) -> DdnsRecord:
    record = ddns_service.create_ddns_record(
        session, values=_values(name=name, domain=domain, **overrides), settings=settings
    )
    record.next_sync_at = utcnow() - timedelta(minutes=1)
    session.commit()
    return record


def test_tick_all_executes_due_ddns(session, session_factory, settings) -> None:
    record = _make_due(session, settings, name="home", domain="home.example.com")
    scheduler = _make_scheduler(session_factory, _StubResolver())

    result = scheduler.tick_all()

    assert [item.record_id for item in result.ddns] == [record.id]
    assert result.subscriptions == []
    assert len(mock_calls()) == 1

    session.expire_all()
    refreshed = session.get(DdnsRecord, record.id)
    assert refreshed.last_ip == "203.0.113.10"
    assert refreshed.last_status == "success"

    run = session.scalars(select(TaskRun).where(TaskRun.task_type == TaskType.ddns_sync.value)).one()
    assert run.status == TaskRunStatus.success.value
    assert run.trigger == "scheduled"
    assert run.planned_at is not None


def test_tick_all_without_due_records_is_noop(session, session_factory, settings) -> None:
    ddns_service.create_ddns_record(
        session, values=_values(auto_sync_enabled=False), settings=settings
    )
    scheduler = _make_scheduler(session_factory, _StubResolver())

    result = scheduler.tick_all()
    assert result.ddns == []
    assert result.subscriptions == []
    assert mock_calls() == []
    assert session.scalar(select(TaskRun)) is None


def test_disabled_records_are_never_scheduled(session, session_factory, settings) -> None:
    record = _make_due(session, settings, name="off", domain="off.example.com", enabled=False)
    scheduler = _make_scheduler(session_factory, _StubResolver())

    result = scheduler.tick_all()
    assert result.ddns == []
    assert mock_calls() == []
    session.refresh(record)
    assert record.last_status == "never"
    assert session.scalar(select(TaskRun)) is None


def test_prepare_startup_restores_missing_plan(session, session_factory, settings) -> None:
    record = ddns_service.create_ddns_record(
        session, values=_values(), settings=settings
    )
    record.next_sync_at = None
    session.commit()

    scheduler = _make_scheduler(session_factory, _StubResolver())
    scheduler.prepare_startup()

    session.refresh(record)
    assert record.next_sync_at is not None


def test_scheduled_sync_skips_when_lock_held(session, session_factory, settings) -> None:
    record = _make_due(session, settings, name="home", domain="home.example.com")
    scheduler = _make_scheduler(session_factory, _StubResolver())

    # 先认领，再在锁被占用时执行，模拟手动同步正在进行
    claimed = ddns_service.claim_due_ddns_records(session)
    assert len(claimed) == 1
    with ddns_sync_lock(record.id):
        outcome = ddns_service.run_scheduled_ddns_sync(
            session, record, _StubResolver(), planned_at=claimed[0].planned_at
        )

    assert outcome is None
    assert mock_calls() == []
    run = session.scalars(select(TaskRun)).one()
    assert run.status == TaskRunStatus.skipped.value


def test_multiple_due_records_are_processed_serially(session, session_factory, settings) -> None:
    first = _make_due(session, settings, name="a", domain="a.example.com")
    second = _make_due(
        session,
        settings,
        name="b",
        domain="b.example.com",
        manual_ip="203.0.113.11",
    )
    scheduler = _make_scheduler(session_factory, _StubResolver())

    result = scheduler.tick_all()
    assert {item.record_id for item in result.ddns} == {first.id, second.id}
    assert len(mock_calls()) == 2

    runs = session.scalars(select(TaskRun)).all()
    assert len(runs) == 2
    assert all(run.status == TaskRunStatus.success.value for run in runs)


def test_failure_does_not_block_other_records(session, session_factory, settings) -> None:
    bad = _make_due(
        session,
        settings,
        name="bad",
        domain="bad.example.com",
        provider_config={"simulate_failure": True},
    )
    good = _make_due(session, settings, name="good", domain="good.example.com")
    scheduler = _make_scheduler(session_factory, _StubResolver())

    scheduler.tick_all()

    session.expire_all()
    assert session.get(DdnsRecord, bad.id).last_status == "failed"
    assert session.get(DdnsRecord, good.id).last_status == "success"

    runs = session.scalars(select(TaskRun).order_by(TaskRun.id)).all()
    assert [run.status for run in runs] == ["failed", "success"]
    assert runs[0].error


def test_scheduler_logs_redacted_error(session, session_factory, settings, caplog) -> None:
    token = "9f8e7d6c5b4a1"
    _make_due(session, settings, name="home", domain="home.example.com")
    scheduler = _make_scheduler(
        session_factory,
        _StubResolver(error=RuntimeError(f"探测失败 https://sub.example.com/{token}")),
    )

    caplog.set_level(logging.ERROR, logger="app.scheduler")
    scheduler.tick_all()

    assert token not in caplog.text

def test_manual_and_scheduled_use_the_same_lock(session, settings) -> None:
    record = ddns_service.create_ddns_record(session, values=_values(), settings=settings)
    with ddns_sync_lock(record.id):
        with pytest.raises(Exception):
            ddns_service.run_manual_ddns_sync(session, record, _StubResolver())