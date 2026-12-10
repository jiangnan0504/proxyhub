"""DDNS 服务层测试（第四阶段 D）。

不访问网络：provider 是本地 mock，探测使用替身解析器。
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import select, text

from app.models.ddns_record import DdnsRecord, DdnsSyncStatus
from app.models.mixins import as_utc, utcnow
from app.models.task_run import TaskRun, TaskRunStatus, TaskType
from app.services import ddns_service
from app.services.ddns.base import DdnsUpdateResult
from app.services.ddns.mock import mock_calls, reset_mock_calls
from app.services.ddns_service import DdnsSyncOutcome
from app.services.errors import ConflictError, NotFoundError, ValidationError
from app.services.refresh_lock import ddns_sync_lock


@pytest.fixture(autouse=True)
def _reset_mock() -> None:
    reset_mock_calls()


class _StubResolver:
    def __init__(self, ip: str | None = None, error: Exception | None = None) -> None:
        self.ip = ip
        self.error = error
        self.urls: list[str] = []

    def resolve(self, probe_url: str) -> str:
        self.urls.append(probe_url)
        if self.error is not None:
            raise self.error
        assert self.ip is not None
        return self.ip


def _manual_values(**overrides: object) -> dict:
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
        "auto_sync_enabled": False,
        "sync_interval_minutes": None,
    }
    values.update(overrides)
    return values


def _probe_values(**overrides: object) -> dict:
    values = _manual_values(
        ip_source="probe",
        manual_ip=None,
        probe_url="https://ip.example.com/my-token",
    )
    values.update(overrides)
    return values


# --------------------------------------------------------------------------- #
# 创建与校验
# --------------------------------------------------------------------------- #

def test_create_manual_record(session, settings) -> None:
    record = ddns_service.create_ddns_record(session, values=_manual_values(), settings=settings)
    assert record.id is not None
    assert record.record_type == "A"
    assert record.ip_source == "manual"
    assert record.manual_ip == "203.0.113.10"
    assert record.probe_url is None
    assert record.last_status == DdnsSyncStatus.never.value
    assert record.next_sync_at is None


def test_create_rejects_unsupported_record_type(session, settings) -> None:
    with pytest.raises(ValidationError, match="A 记录"):
        ddns_service.create_ddns_record(
            session, values=_manual_values(record_type="AAAA"), settings=settings
        )


def test_create_rejects_invalid_manual_ip(session, settings) -> None:
    with pytest.raises(ValidationError):
        ddns_service.create_ddns_record(
            session, values=_manual_values(manual_ip="2001:db8::1"), settings=settings
        )


def test_create_rejects_duplicate_domain(session, settings) -> None:
    ddns_service.create_ddns_record(session, values=_manual_values(), settings=settings)
    with pytest.raises(ValidationError, match="已存在"):
        ddns_service.create_ddns_record(session, values=_manual_values(), settings=settings)


def test_create_probe_requires_http_url(session, settings) -> None:
    with pytest.raises(ValidationError, match="探测地址"):
        ddns_service.create_ddns_record(
            session, values=_probe_values(probe_url="ftp://ip.example.com/ip"), settings=settings
        )


def test_probe_url_is_encrypted_at_rest(session, settings) -> None:
    record = ddns_service.create_ddns_record(
        session, values=_probe_values(probe_url="https://ip.example.com/secret-token-abc"), settings=settings
    )
    raw = session.execute(
        text("SELECT probe_url FROM ddns_records WHERE id = :id"), {"id": record.id}
    ).scalar_one()
    assert raw.startswith("enc:v1:")
    assert "secret-token-abc" not in raw
    # ORM 读取时透明解密
    session.expire_all()
    assert ddns_service.get_ddns_record(session, record.id).probe_url.endswith("secret-token-abc")


def test_provider_config_is_encrypted_at_rest(session, settings) -> None:
    record = ddns_service.create_ddns_record(
        session,
        values=_manual_values(provider_config={"api_token": "super-secret-token"}),
        settings=settings,
    )
    raw = session.execute(
        text("SELECT provider_config FROM ddns_records WHERE id = :id"), {"id": record.id}
    ).scalar_one()
    assert "super-secret-token" not in str(raw)


def test_domain_validation_rejects_scheme_and_wildcard() -> None:
    for value in ("https://home.example.com", "*.example.com", "home", "home..example.com"):
        with pytest.raises(ValidationError):
            ddns_service.normalize_domain(value)


# --------------------------------------------------------------------------- #
# 同步
# --------------------------------------------------------------------------- #

def test_manual_sync_updates_record_and_writes_task_log(session, settings) -> None:
    record = ddns_service.create_ddns_record(session, values=_manual_values(), settings=settings)
    resolver = _StubResolver()
    outcome = ddns_service.run_manual_ddns_sync(session, record, resolver)

    assert outcome.status == DdnsSyncStatus.success.value
    assert outcome.ip == "203.0.113.10"
    assert outcome.updated is True
    assert outcome.previous_ip is None
    assert len(mock_calls()) == 1

    run = session.scalars(select(TaskRun).where(TaskRun.task_type == TaskType.ddns_sync.value)).one()
    assert run.status == TaskRunStatus.success.value
    assert run.trigger == "manual"
    assert run.ddns_record_id == record.id
    assert run.ddns_record_name == "home"
    assert run.subscription_id is None


def test_manual_sync_unchanged_skips_provider(session, settings) -> None:
    record = ddns_service.create_ddns_record(session, values=_manual_values(), settings=settings)
    ddns_service.run_manual_ddns_sync(session, record, _StubResolver())

    outcome = ddns_service.run_manual_ddns_sync(session, record, _StubResolver())
    assert outcome.status == DdnsSyncStatus.unchanged.value
    assert outcome.updated is False
    assert len(mock_calls()) == 1  # 第二次没有调用 provider


def test_manual_sync_force_calls_provider(session, settings) -> None:
    record = ddns_service.create_ddns_record(session, values=_manual_values(), settings=settings)
    ddns_service.run_manual_ddns_sync(session, record, _StubResolver())

    outcome = ddns_service.run_manual_ddns_sync(session, record, _StubResolver(), force=True)
    assert outcome.status == DdnsSyncStatus.success.value
    assert len(mock_calls()) == 2


def test_sync_failure_preserves_last_ip(session, settings) -> None:
    record = ddns_service.create_ddns_record(session, values=_manual_values(), settings=settings)
    ddns_service.run_manual_ddns_sync(session, record, _StubResolver())

    failing = _manual_values(provider_config={"simulate_failure": True})
    ddns_service.update_ddns_record(
        session, record, {"provider_config": failing["provider_config"]}, settings=settings
    )

    with pytest.raises(Exception):
        ddns_service.run_manual_ddns_sync(session, record, _StubResolver("203.0.113.99"), force=True)

    session.refresh(record)
    assert record.last_ip == "203.0.113.10"  # 保留上一次成功写入的地址
    assert record.last_status == DdnsSyncStatus.failed.value
    assert record.last_error

    run = session.scalars(
        select(TaskRun).where(TaskRun.task_type == TaskType.ddns_sync.value).order_by(TaskRun.id.desc())
    ).first()
    assert run is not None and run.status == TaskRunStatus.failed.value


def test_sync_disabled_record_is_rejected(session, settings) -> None:
    record = ddns_service.create_ddns_record(
        session, values=_manual_values(enabled=False), settings=settings
    )
    with pytest.raises(ValidationError, match="已停用"):
        ddns_service.run_manual_ddns_sync(session, record, _StubResolver())


def test_probe_sync_uses_resolver(session, settings) -> None:
    record = ddns_service.create_ddns_record(session, values=_probe_values(), settings=settings)
    resolver = _StubResolver("198.51.100.7")
    outcome = ddns_service.run_manual_ddns_sync(session, record, resolver)

    assert outcome.ip == "198.51.100.7"
    assert resolver.urls == ["https://ip.example.com/my-token"]
    assert record.manual_ip is None


def test_concurrent_sync_is_rejected(session, settings) -> None:
    record = ddns_service.create_ddns_record(session, values=_manual_values(), settings=settings)
    with ddns_sync_lock(record.id):
        with pytest.raises(ConflictError):
            ddns_service.run_manual_ddns_sync(session, record, _StubResolver())
    # 没有留下多余的任务记录
    assert session.scalar(select(TaskRun)) is None


def test_error_summary_is_redacted(session, settings) -> None:
    record = ddns_service.create_ddns_record(session, values=_probe_values(), settings=settings)
    token = "9f8e7d6c5b4a1"
    resolver = _StubResolver(error=RuntimeError(f"探测失败 https://sub.example.com/{token}"))
    with pytest.raises(RuntimeError):
        ddns_service.run_manual_ddns_sync(session, record, resolver)

    run = session.scalars(select(TaskRun)).one()
    assert token not in (run.error or "")
    assert token not in (run.message or "")


def test_provider_success_message_is_redacted(session, settings, monkeypatch) -> None:
    token = "9f8e7d6c5b4a1"

    class LeakyProvider:
        def update_a_record(self, *, domain: str, ip: str, ttl: int, config: dict) -> DdnsUpdateResult:
            return DdnsUpdateResult(
                changed=True,
                message=f"已更新 https://sub.example.com/{token}",
            )

    monkeypatch.setattr(ddns_service, "get_provider", lambda slug: LeakyProvider())
    record = ddns_service.create_ddns_record(session, values=_manual_values(), settings=settings)
    outcome = ddns_service.run_manual_ddns_sync(session, record, _StubResolver())

    assert token not in outcome.message
    run = session.scalars(select(TaskRun)).one()
    assert token not in (run.message or "")


# --------------------------------------------------------------------------- #
# 更新与删除
# --------------------------------------------------------------------------- #

def test_update_target_resets_last_sync(session, settings) -> None:
    record = ddns_service.create_ddns_record(session, values=_manual_values(), settings=settings)
    ddns_service.run_manual_ddns_sync(session, record, _StubResolver())
    assert record.last_ip == "203.0.113.10"

    updated = ddns_service.update_ddns_record(
        session, record, {"domain": "new.example.com"}, settings=settings
    )
    assert updated.domain == "new.example.com"
    assert updated.last_ip is None
    assert updated.last_status == DdnsSyncStatus.never.value


def test_update_partial_keeps_other_fields(session, settings) -> None:
    record = ddns_service.create_ddns_record(session, values=_manual_values(), settings=settings)
    updated = ddns_service.update_ddns_record(
        session, record, {"name": "renamed"}, settings=settings
    )
    assert updated.name == "renamed"
    assert updated.domain == "home.example.com"
    assert updated.manual_ip == "203.0.113.10"


def test_delete_keeps_task_history(session, settings) -> None:
    record = ddns_service.create_ddns_record(session, values=_manual_values(), settings=settings)
    ddns_service.run_manual_ddns_sync(session, record, _StubResolver())
    record_id = record.id

    result = ddns_service.delete_ddns_record(session, record)
    assert result.record_id == record_id
    assert session.get(DdnsRecord, record_id) is None

    run = session.scalars(select(TaskRun)).one()
    assert run.ddns_record_id is None  # ON DELETE SET NULL
    assert run.ddns_record_name == "home"


def test_get_missing_record_raises(session) -> None:
    with pytest.raises(NotFoundError):
        ddns_service.get_ddns_record(session, 999)


# --------------------------------------------------------------------------- #
# 调度计划
# --------------------------------------------------------------------------- #

def test_schedule_set_and_reconcile(session, settings) -> None:
    now = utcnow()
    record = ddns_service.create_ddns_record(session, values=_manual_values(), settings=settings)

    updated = ddns_service.set_ddns_schedule(
        session,
        record,
        enabled=True,
        interval_minutes=30,
        min_interval=5,
        max_interval=1440,
        now=now,
    )
    assert updated.auto_sync_enabled is True
    assert updated.sync_interval_minutes == 30
    assert updated.next_sync_at is not None

    # 停用记录后计划应被清空
    ddns_service.update_ddns_record(session, record, {"enabled": False}, settings=settings)
    assert ddns_service.reconcile_ddns_schedules(session) == 0
    session.refresh(record)
    assert record.next_sync_at is None


def test_claim_due_records_only_once(session, settings) -> None:
    now = utcnow()
    record = ddns_service.create_ddns_record(session, values=_manual_values(), settings=settings)
    ddns_service.set_ddns_schedule(
        session,
        record,
        enabled=True,
        interval_minutes=10,
        min_interval=5,
        max_interval=1440,
        now=now,
    )
    record.next_sync_at = now - timedelta(minutes=1)
    session.commit()

    claimed = ddns_service.claim_due_ddns_records(session, now=now)
    assert [item.record_id for item in claimed] == [record.id]
    assert ddns_service.claim_due_ddns_records(session, now=now) == []


def test_disabled_records_are_not_claimed(session, settings) -> None:
    now = utcnow()
    record = ddns_service.create_ddns_record(
        session, values=_manual_values(enabled=False, auto_sync_enabled=True, sync_interval_minutes=10),
        settings=settings,
    )
    record.next_sync_at = now - timedelta(minutes=1)
    session.commit()
    assert ddns_service.claim_due_ddns_records(session, now=now) == []


def test_manual_sync_advances_next_sync(session, settings) -> None:
    now = utcnow()
    record = ddns_service.create_ddns_record(
        session,
        values=_manual_values(auto_sync_enabled=True, sync_interval_minutes=15),
        settings=settings,
    )
    record.next_sync_at = now - timedelta(minutes=1)
    session.commit()

    ddns_service.run_manual_ddns_sync(session, record, _StubResolver())
    session.refresh(record)
    assert record.next_sync_at is not None
    assert as_utc(record.next_sync_at) > now