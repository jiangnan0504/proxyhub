"""DDNS 服务（第四阶段 D）。

职责：
* DDNS 记录的增删改查与唯一性校验；
* 公网 IPv4 解析（手工填写 / 受控 HTTP 探测）；
* 调用 provider 提交 A 记录更新，并把结果写进 ``task_runs``；
* 自动同步计划的设置、启动对齐与到期认领。

安全与失败保护：
* 只支持 A 记录；不连接任何真实 DNS 服务（当前唯一 provider 是本地 mock）。
* 同步失败**不会**改动 ``last_ip``，保留上一次成功写入的地址。
* 任务日志只保存脱敏摘要；``probe_url`` 与 ``provider_config`` 在库中加密。
* 手动与定时同步共用同一把 :func:`app.services.refresh_lock.ddns_sync_lock`，
  同一记录不会并发执行；锁只覆盖单进程（与订阅刷新一致）。
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Protocol

from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.redaction import mask_url, redact_text, safe_error_message
from app.models.ddns_record import DdnsIpSource, DdnsRecord, DdnsSyncStatus
from app.models.mixins import as_utc, utcnow
from app.models.task_run import TaskRun, TaskRunStatus, TaskTrigger, TaskType
from app.services.ddns.base import DdnsProvider
from app.services.ddns.registry import get_provider, is_known_provider
from app.services.errors import ConflictError, NotFoundError, ValidationError
from app.services.refresh_lock import ddns_sync_lock

logger = logging.getLogger(__name__)

RECORD_TYPE_A = "A"
SUPPORTED_RECORD_TYPES = (RECORD_TYPE_A,)
DEFAULT_TTL = 600
MIN_TTL = 60
MAX_TTL = 86400

MAX_ERROR_LENGTH = 500
MAX_MESSAGE_LENGTH = 300

SKIPPED_MESSAGE = "该 DDNS 记录正在同步中，本次定时任务已跳过，下一周期会再次尝试"
UNCHANGED_MESSAGE = "公网地址未变化，本次未调用 provider"

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_MAX_DOMAIN_LENGTH = 253


class IpResolver(Protocol):
    """只要能解析出 IPv4 即可，便于测试注入替身。"""

    def resolve(self, probe_url: str) -> str: ...


@dataclass(frozen=True)
class ClaimedDdnsRecord:
    """一次被本进程认领的到期 DDNS 同步。"""

    record_id: int
    planned_at: datetime


@dataclass
class DdnsSyncOutcome:
    """一次同步的结果（不含凭据）。"""

    status: str
    ip: str | None
    previous_ip: str | None
    updated: bool
    provider: str
    message: str
    error: str | None
    duration_ms: int


@dataclass
class DdnsDeleteResult:
    record_id: int
    name: str


# --------------------------------------------------------------------------- #
# 校验
# --------------------------------------------------------------------------- #

def normalize_domain(value: str) -> str:
    """校验并规范化域名（只接受主机名，不接受协议/路径/端口/通配符）。"""
    text = (value or "").strip().lower().rstrip(".")
    if not text:
        raise ValidationError("域名不能为空")
    if "://" in text or "/" in text or "@" in text or ":" in text or " " in text:
        raise ValidationError("域名格式不正确（只填写主机名，不要包含协议、路径或端口）")
    if "*" in text:
        raise ValidationError("不支持通配符域名")
    if len(text) > _MAX_DOMAIN_LENGTH:
        raise ValidationError(f"域名长度不能超过 {_MAX_DOMAIN_LENGTH} 个字符")

    labels = text.split(".")
    if len(labels) < 2:
        raise ValidationError("域名至少需要包含两级（例如 home.example.com）")
    if any(not label or not _LABEL_RE.match(label) for label in labels):
        raise ValidationError("域名格式不正确（标签只能包含字母、数字与连字符）")
    return text


def _normalize_record_type(value: str) -> str:
    normalized = (value or "").strip().upper()
    if normalized not in SUPPORTED_RECORD_TYPES:
        raise ValidationError("本阶段只支持 A 记录")
    return normalized


def _normalize_ttl(value: int) -> int:
    try:
        ttl = int(value)
    except (TypeError, ValueError) as exc:
        raise ValidationError("TTL 必须是整数") from exc
    if not MIN_TTL <= ttl <= MAX_TTL:
        raise ValidationError(f"TTL 必须在 {MIN_TTL} 到 {MAX_TTL} 秒之间")
    return ttl


def _normalize_name(value: str) -> str:
    text = (value or "").strip()
    if not text:
        raise ValidationError("名称不能为空")
    if len(text) > 128:
        raise ValidationError("名称不能超过 128 个字符")
    return text


def _normalize_ip_source(value: str) -> str:
    normalized = (value or "").strip().lower()
    allowed = {item.value for item in DdnsIpSource}
    if normalized not in allowed:
        raise ValidationError("公网地址来源只能是 manual 或 probe")
    return normalized


def _normalize_provider(value: str) -> str:
    normalized = (value or "").strip().lower()
    if not is_known_provider(normalized):
        supported = "mock"
        raise ValidationError(f"不支持的 DDNS provider：{value!r}（当前支持：{supported}）")
    return normalized


def _validate_values(values: dict[str, Any]) -> dict[str, Any]:
    """校验并返回可直接写库的字段集合。"""
    provider = _normalize_provider(values.get("provider", "mock"))
    domain = normalize_domain(values.get("domain", ""))
    record_type = _normalize_record_type(values.get("record_type", RECORD_TYPE_A))
    ttl = _normalize_ttl(values.get("ttl", DEFAULT_TTL))
    ip_source = _normalize_ip_source(values.get("ip_source", DdnsIpSource.manual.value))

    manual_ip = values.get("manual_ip")
    probe_url = values.get("probe_url")
    if ip_source == DdnsIpSource.manual.value:
        from app.services.ddns.ip_source import normalize_ipv4

        try:
            manual_ip = normalize_ipv4(str(manual_ip or ""))
        except ValueError as exc:
            raise ValidationError(f"手工地址不合法：{exc}") from exc
        probe_url = None
    else:
        text = (probe_url or "").strip() if isinstance(probe_url, str) else ""
        if not text:
            raise ValidationError("探测模式需要填写探测地址")
        from app.services.url_safety import UnsafeUrlError, validate_url_structure

        try:
            probe_url = validate_url_structure(text)
        except UnsafeUrlError as exc:
            raise ValidationError(f"探测地址不合法：{exc.message}") from exc
        manual_ip = None

    config = values.get("provider_config") or {}
    if not isinstance(config, dict):
        raise ValidationError("provider 配置必须是对象")
    if any(not isinstance(key, str) for key in config):
        raise ValidationError("provider 配置的键必须是字符串")

    return {
        "name": _normalize_name(values.get("name", "")),
        "provider": provider,
        "domain": domain,
        "record_type": record_type,
        "ttl": ttl,
        "enabled": bool(values.get("enabled", True)),
        "ip_source": ip_source,
        "manual_ip": manual_ip,
        "probe_url": probe_url,
        "provider_config": dict(config),
        "auto_sync_enabled": bool(values.get("auto_sync_enabled", False)),
        "sync_interval_minutes": values.get("sync_interval_minutes"),
    }


def _validate_interval(
    enabled: bool,
    interval: int | None,
    *,
    min_interval: int,
    max_interval: int,
) -> int | None:
    if interval is not None:
        try:
            interval = int(interval)
        except (TypeError, ValueError) as exc:
            raise ValidationError("同步周期必须是整数（分钟）") from exc
        if not min_interval <= interval <= max_interval:
            raise ValidationError(
                f"同步周期必须在 {min_interval} 到 {max_interval} 分钟之间"
            )
    if enabled and interval is None:
        raise ValidationError("启用自动同步需要指定同步周期（分钟）")
    return interval


def _compute_next_sync(record: DdnsRecord, moment: datetime) -> datetime | None:
    if not record.auto_sync_enabled or not record.enabled:
        return None
    interval = record.sync_interval_minutes
    if not interval:
        return None
    base = as_utc(record.last_synced_at) or moment
    return base + timedelta(minutes=interval)


# --------------------------------------------------------------------------- #
# 查询与增删改
# --------------------------------------------------------------------------- #

def get_ddns_record(db: Session, record_id: int) -> DdnsRecord:
    record = db.get(DdnsRecord, record_id)
    if record is None:
        raise NotFoundError("DDNS 记录不存在")
    return record


def list_ddns_records(
    db: Session,
    *,
    page: int = 1,
    page_size: int = 20,
    enabled: bool | None = None,
) -> tuple[list[DdnsRecord], int]:
    conditions = []
    if enabled is not None:
        conditions.append(DdnsRecord.enabled.is_(enabled))

    count_statement = select(func.count()).select_from(DdnsRecord)
    list_statement = select(DdnsRecord)
    for condition in conditions:
        count_statement = count_statement.where(condition)
        list_statement = list_statement.where(condition)

    total = db.scalar(count_statement) or 0
    items = list(
        db.scalars(
            list_statement.order_by(DdnsRecord.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return items, total


def create_ddns_record(
    db: Session,
    *,
    values: dict[str, Any],
    settings: Settings,
    now: datetime | None = None,
) -> DdnsRecord:
    moment = now or utcnow()
    validated = _validate_values(values)
    validated["sync_interval_minutes"] = _validate_interval(
        validated["auto_sync_enabled"],
        validated["sync_interval_minutes"],
        min_interval=settings.ddns_min_sync_interval_minutes,
        max_interval=settings.ddns_max_sync_interval_minutes,
    )

    record = DdnsRecord(**validated)
    record.last_status = DdnsSyncStatus.never.value
    record.next_sync_at = _compute_next_sync(record, moment)
    db.add(record)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ValidationError(
            "同一 provider 下的该域名已存在 A 记录配置，请先删除或修改原记录"
        ) from exc
    db.refresh(record)
    logger.info("已创建 DDNS 记录：id=%s provider=%s domain=%s", record.id, record.provider, record.domain)
    return record


def update_ddns_record(
    db: Session,
    record: DdnsRecord,
    changes: dict[str, Any],
    *,
    settings: Settings,
    now: datetime | None = None,
) -> DdnsRecord:
    moment = now or utcnow()
    merged = {
        "name": record.name,
        "provider": record.provider,
        "domain": record.domain,
        "record_type": record.record_type,
        "ttl": record.ttl,
        "enabled": record.enabled,
        "ip_source": record.ip_source,
        "manual_ip": record.manual_ip,
        "probe_url": record.probe_url,
        "provider_config": record.provider_config,
        "auto_sync_enabled": record.auto_sync_enabled,
        "sync_interval_minutes": record.sync_interval_minutes,
    }
    merged.update(changes)
    validated = _validate_values(merged)
    validated["sync_interval_minutes"] = _validate_interval(
        validated["auto_sync_enabled"],
        validated["sync_interval_minutes"],
        min_interval=settings.ddns_min_sync_interval_minutes,
        max_interval=settings.ddns_max_sync_interval_minutes,
    )

    target_changed = (
        validated["provider"] != record.provider
        or validated["domain"] != record.domain
        or validated["record_type"] != record.record_type
    )

    for key, value in validated.items():
        setattr(record, key, value)

    if target_changed:
        # 旧地址属于旧目标，不能继续当作"已同步"的依据
        record.last_ip = None
        record.last_synced_at = None
        record.last_status = DdnsSyncStatus.never.value
        record.last_error = None
        record.last_duration_ms = None

    record.next_sync_at = _compute_next_sync(record, moment)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ValidationError(
            "同一 provider 下的该域名已存在 A 记录配置，请先删除或修改原记录"
        ) from exc
    db.refresh(record)
    return record


def delete_ddns_record(db: Session, record: DdnsRecord) -> DdnsDeleteResult:
    result = DdnsDeleteResult(record_id=record.id, name=record.name)
    db.delete(record)
    db.commit()
    logger.info("已删除 DDNS 记录：id=%s", result.record_id)
    return result


def set_ddns_schedule(
    db: Session,
    record: DdnsRecord,
    *,
    enabled: bool,
    interval_minutes: int | None,
    min_interval: int,
    max_interval: int,
    now: datetime | None = None,
) -> DdnsRecord:
    moment = now or utcnow()
    interval = _validate_interval(
        enabled, interval_minutes, min_interval=min_interval, max_interval=max_interval
    )
    if interval is not None:
        record.sync_interval_minutes = interval
    record.auto_sync_enabled = bool(enabled)
    record.next_sync_at = _compute_next_sync(record, moment) if enabled else None
    db.commit()
    db.refresh(record)
    return record


def reconcile_ddns_schedules(db: Session, *, now: datetime | None = None) -> int:
    """启动时对齐计划：停用的清空，启用但缺失的补上。"""
    moment = now or utcnow()

    stale = db.execute(
        update(DdnsRecord)
        .where(
            or_(
                DdnsRecord.enabled.is_(False),
                DdnsRecord.auto_sync_enabled.is_(False),
            ),
            DdnsRecord.next_sync_at.is_not(None),
        )
        .values(next_sync_at=None)
    ).rowcount or 0

    pending = list(
        db.scalars(
            select(DdnsRecord).where(
                DdnsRecord.enabled.is_(True),
                DdnsRecord.auto_sync_enabled.is_(True),
                DdnsRecord.sync_interval_minutes.is_not(None),
                DdnsRecord.next_sync_at.is_(None),
            )
        )
    )
    for record in pending:
        interval = record.sync_interval_minutes or 0
        base = as_utc(record.last_synced_at) or moment
        record.next_sync_at = base + timedelta(minutes=interval)

    db.commit()
    if stale or pending:
        logger.info("DDNS 同步计划已对齐：清空 %s 条，补充 %s 条", stale, len(pending))
    return len(pending)


def claim_due_ddns_records(
    db: Session,
    *,
    batch_size: int = 20,
    now: datetime | None = None,
) -> list[ClaimedDdnsRecord]:
    """用条件更新认领到期记录，重复轮询不会重复执行。"""
    moment = now or utcnow()
    rows = db.execute(
        select(
            DdnsRecord.id,
            DdnsRecord.next_sync_at,
            DdnsRecord.sync_interval_minutes,
        )
        .where(
            DdnsRecord.enabled.is_(True),
            DdnsRecord.auto_sync_enabled.is_(True),
            DdnsRecord.sync_interval_minutes.is_not(None),
            DdnsRecord.next_sync_at.is_not(None),
            DdnsRecord.next_sync_at <= moment,
        )
        .order_by(DdnsRecord.next_sync_at)
        .limit(batch_size)
    ).all()

    claimed: list[ClaimedDdnsRecord] = []
    for record_id, planned_at, interval in rows:
        planned = as_utc(planned_at) or moment
        next_run = planned + timedelta(minutes=interval or 0)
        result = db.execute(
            update(DdnsRecord)
            .where(
                DdnsRecord.id == record_id,
                DdnsRecord.next_sync_at == planned_at,
            )
            .values(next_sync_at=next_run)
        )
        if result.rowcount == 1:
            claimed.append(ClaimedDdnsRecord(record_id=record_id, planned_at=planned))

    db.commit()
    return claimed


# --------------------------------------------------------------------------- #
# 任务记录
# --------------------------------------------------------------------------- #

def _begin_run(
    db: Session,
    record: DdnsRecord,
    *,
    trigger: str,
    planned_at: datetime | None = None,
) -> TaskRun:
    run = TaskRun(
        task_type=TaskType.ddns_sync.value,
        ddns_record_id=record.id,
        ddns_record_name=record.name,
        trigger=trigger,
        status=TaskRunStatus.running.value,
        planned_at=planned_at,
        started_at=utcnow(),
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def _finish_run(db: Session, run: TaskRun, outcome: DdnsSyncOutcome) -> None:
    run.status = (
        TaskRunStatus.failed.value
        if outcome.status == DdnsSyncStatus.failed.value
        else TaskRunStatus.success.value
    )
    run.duration_ms = outcome.duration_ms
    run.message = (outcome.message or "")[:MAX_MESSAGE_LENGTH] or None
    run.error = (redact_text(outcome.error or "")[:MAX_ERROR_LENGTH]) or None
    run.finished_at = utcnow()
    try:
        db.add(run)
        db.commit()
    except Exception:  # noqa: BLE001 - 写日志失败不影响同步结果
        db.rollback()
        logger.warning("写入 DDNS 任务结果失败：任务 id=%s", run.id)


def _finish_with_error(db: Session, run: TaskRun, exc: BaseException) -> None:
    try:
        db.rollback()
        run.status = TaskRunStatus.failed.value
        run.message = "DDNS 同步失败，详细原因见错误摘要"
        run.error = (redact_text(safe_error_message(exc))[:MAX_ERROR_LENGTH]) or None
        run.finished_at = utcnow()
        db.add(run)
        db.commit()
    except Exception:  # noqa: BLE001
        db.rollback()
        logger.warning("写入 DDNS 失败状态时出错：任务 id=%s", run.id)


def _record_skipped(
    db: Session,
    record: DdnsRecord,
    *,
    planned_at: datetime | None,
    trigger: str,
) -> None:
    now = utcnow()
    run = TaskRun(
        task_type=TaskType.ddns_sync.value,
        ddns_record_id=record.id,
        ddns_record_name=record.name,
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
    except Exception:  # noqa: BLE001
        db.rollback()
        logger.warning("写入 DDNS 跳过记录失败：记录 id=%s", record.id)


# --------------------------------------------------------------------------- #
# 同步
# --------------------------------------------------------------------------- #

def _resolve_ip(record: DdnsRecord, resolver: IpResolver) -> str:
    if record.ip_source == DdnsIpSource.probe.value:
        return resolver.resolve(record.probe_url or "")
    from app.services.ddns.ip_source import normalize_ipv4

    try:
        return normalize_ipv4(record.manual_ip or "")
    except ValueError as exc:
        raise ValidationError(f"手工地址不合法：{exc}") from exc


def _sync_locked(
    db: Session,
    record: DdnsRecord,
    resolver: IpResolver,
    *,
    force: bool,
) -> DdnsSyncOutcome:
    started = time.monotonic()
    previous = record.last_ip
    provider_slug = record.provider

    try:
        ip = _resolve_ip(record, resolver)
        if ip == previous and not force:
            status = DdnsSyncStatus.unchanged.value
            updated = False
            message = UNCHANGED_MESSAGE
        else:
            provider: DdnsProvider = get_provider(provider_slug)
            result = provider.update_a_record(
                domain=record.domain,
                ip=ip,
                ttl=record.ttl,
                config=dict(record.provider_config or {}),
            )
            status = DdnsSyncStatus.success.value
            updated = bool(result.changed or ip != previous)
            message = (
                redact_text(result.message or "")[:MAX_MESSAGE_LENGTH]
                or "provider 已接受更新"
            )
    except Exception as exc:  # noqa: BLE001 - 失败要落库后再抛出
        duration_ms = int((time.monotonic() - started) * 1000)
        db.rollback()
        record.last_status = DdnsSyncStatus.failed.value
        record.last_error = (redact_text(safe_error_message(exc))[:MAX_ERROR_LENGTH]) or None
        record.last_duration_ms = duration_ms
        try:
            db.add(record)
            db.commit()
        except Exception:  # noqa: BLE001
            db.rollback()
            logger.warning("写入 DDNS 失败状态失败：记录 id=%s", record.id)
        raise

    duration_ms = int((time.monotonic() - started) * 1000)
    record.last_ip = ip
    record.last_synced_at = utcnow()
    record.last_status = status
    record.last_error = None
    record.last_duration_ms = duration_ms
    record.next_sync_at = _compute_next_sync(record, utcnow())
    db.add(record)
    db.commit()

    return DdnsSyncOutcome(
        status=status,
        ip=ip,
        previous_ip=previous,
        updated=updated,
        provider=provider_slug,
        message=message,
        error=None,
        duration_ms=duration_ms,
    )


def run_manual_ddns_sync(
    db: Session,
    record: DdnsRecord,
    resolver: IpResolver,
    *,
    force: bool = False,
) -> DdnsSyncOutcome:
    """手动同步：与定时任务共用锁与业务逻辑，并写一条 ``trigger=manual`` 的任务日志。"""
    if not record.enabled:
        raise ValidationError("该 DDNS 记录已停用，请先启用后再同步")

    with ddns_sync_lock(record.id):
        run = _begin_run(db, record, trigger=TaskTrigger.manual.value)
        try:
            outcome = _sync_locked(db, record, resolver, force=force)
        except Exception as exc:  # noqa: BLE001 - 记录后再向上抛出
            _finish_with_error(db, run, exc)
            raise
        _finish_run(db, run, outcome)
        return outcome


def run_scheduled_ddns_sync(
    db: Session,
    record: DdnsRecord,
    resolver: IpResolver,
    *,
    planned_at: datetime | None = None,
) -> DdnsSyncOutcome | None:
    """定时同步：拿不到锁时记录一条 ``skipped`` 日志并返回 ``None``。"""
    if not record.enabled or not record.auto_sync_enabled:
        return None

    try:
        with ddns_sync_lock(record.id):
            run = _begin_run(
                db, record, trigger=TaskTrigger.scheduled.value, planned_at=planned_at
            )
            try:
                outcome = _sync_locked(db, record, resolver, force=False)
            except Exception as exc:  # noqa: BLE001
                _finish_with_error(db, run, exc)
                raise
            _finish_run(db, run, outcome)
            return outcome
    except ConflictError:
        logger.info("定时 DDNS 同步跳过（该记录正在同步中）：id=%s", record.id)
        _record_skipped(
            db, record, planned_at=planned_at, trigger=TaskTrigger.scheduled.value
        )
        return None


# --------------------------------------------------------------------------- #
# 展示辅助
# --------------------------------------------------------------------------- #

def masked_probe_url(record: DdnsRecord) -> str | None:
    if not record.probe_url:
        return None
    return mask_url(record.probe_url)


def provider_config_keys(record: DdnsRecord) -> list[str]:
    """只返回配置的键名，绝不返回任何值。"""
    config = record.provider_config or {}
    if not isinstance(config, dict):
        return []
    return sorted(str(key) for key in config)


__all__ = [
    "ClaimedDdnsRecord",
    "DdnsDeleteResult",
    "DdnsSyncOutcome",
    "claim_due_ddns_records",
    "create_ddns_record",
    "delete_ddns_record",
    "get_ddns_record",
    "list_ddns_records",
    "masked_probe_url",
    "normalize_domain",
    "provider_config_keys",
    "reconcile_ddns_schedules",
    "run_manual_ddns_sync",
    "run_scheduled_ddns_sync",
    "set_ddns_schedule",
    "update_ddns_record",
]