"""DDNS 接口（第四阶段 D）。

全部注册在管理分组下，沿用 :func:`app.api.deps.require_admin`；
未认证一律 401/503。接口只返回脱敏内容：

* 探测地址只返回脱敏形式；
* provider 配置只返回键名；
* 错误摘要统一经过 :func:`app.core.redaction.redact_text`。

当前唯一可用的 provider 是**本地 mock**，不会连接任何真实 DNS 服务。
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.ddns_record import DdnsRecord
from app.schemas.common import Page, build_page_meta
from app.schemas.ddns import (
    DdnsDeleteResult,
    DdnsProviderListRead,
    DdnsProviderRead,
    DdnsRecordCreate,
    DdnsRecordRead,
    DdnsRecordUpdate,
    DdnsScheduleUpdate,
    DdnsSyncRequest,
    DdnsSyncResult,
)
from app.services import ddns_service
from app.services.ddns.ip_source import PublicIpResolver, get_ddns_probe_resolver
from app.services.ddns.registry import get_provider, list_providers
from app.services.errors import ValidationError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/ddns", tags=["DDNS"])

PROVIDER_NOTE = (
    "当前只内置本地 mock provider：它不会访问网络，也不会修改任何真实域名解析。"
    "真实 DNS 适配器（Cloudflare / 阿里云 DNS 等）尚未接入。"
)


def _provider_display_name(slug: str) -> str:
    try:
        return get_provider(slug).descriptor.display_name
    except ValidationError:  # 数据来自旧版本或手工修改时不让列表接口整体失败
        return slug


def _to_read(record: DdnsRecord) -> DdnsRecordRead:
    return DdnsRecordRead(
        id=record.id,
        name=record.name,
        provider=record.provider,
        provider_display_name=_provider_display_name(record.provider),
        domain=record.domain,
        record_type=record.record_type,
        ttl=record.ttl,
        enabled=record.enabled,
        ip_source=record.ip_source,
        manual_ip=record.manual_ip,
        probe_url_masked=ddns_service.masked_probe_url(record),
        provider_config_keys=ddns_service.provider_config_keys(record),
        auto_sync_enabled=record.auto_sync_enabled,
        sync_interval_minutes=record.sync_interval_minutes,
        next_sync_at=record.next_sync_at,
        last_ip=record.last_ip,
        last_synced_at=record.last_synced_at,
        last_status=record.last_status,
        last_error=record.last_error,
        last_duration_ms=record.last_duration_ms,
        created_at=record.created_at,
        updated_at=record.updated_at,
    )


# 注意：静态路径必须声明在 /{record_id} 之前，否则会被当作路径参数解析。
@router.get("/providers", response_model=DdnsProviderListRead, summary="可用的 DDNS provider")
def read_providers() -> DdnsProviderListRead:
    return DdnsProviderListRead(
        items=[
            DdnsProviderRead(
                slug=item.slug,
                display_name=item.display_name,
                summary=item.summary,
                requires_credentials=item.requires_credentials,
                real_network=item.real_network,
                record_types=list(item.record_types),
            )
            for item in list_providers()
        ],
        note=PROVIDER_NOTE,
    )


@router.get("", response_model=Page[DdnsRecordRead], summary="DDNS 记录列表")
def read_ddns_records(
    page: int = Query(1, ge=1),
    page_size: int | None = Query(None, ge=1),
    enabled: bool | None = Query(None, description="按启用状态筛选"),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Page[DdnsRecordRead]:
    page_size_value = page_size or settings.default_page_size
    if page_size_value > settings.max_page_size:
        raise ValidationError(f"每页条数不能超过 {settings.max_page_size}")

    items, total = ddns_service.list_ddns_records(
        db, page=page, page_size=page_size_value, enabled=enabled
    )
    return Page[DdnsRecordRead](
        items=[_to_read(item) for item in items],
        meta=build_page_meta(page=page, page_size=page_size_value, total=total),
    )


@router.post(
    "",
    response_model=DdnsRecordRead,
    status_code=status.HTTP_201_CREATED,
    summary="新增 DDNS 记录",
)
def create_ddns_record(
    payload: DdnsRecordCreate,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> DdnsRecordRead:
    record = ddns_service.create_ddns_record(
        db, values=payload.model_dump(), settings=settings
    )
    logger.info(
        "新增 DDNS 记录：id=%s provider=%s domain=%s type=%s",
        record.id,
        record.provider,
        record.domain,
        record.record_type,
    )
    return _to_read(record)


@router.get("/{record_id}", response_model=DdnsRecordRead, summary="DDNS 记录详情")
def read_ddns_record(record_id: int, db: Session = Depends(get_db)) -> DdnsRecordRead:
    return _to_read(ddns_service.get_ddns_record(db, record_id))


@router.patch("/{record_id}", response_model=DdnsRecordRead, summary="编辑 DDNS 记录")
def update_ddns_record(
    record_id: int,
    payload: DdnsRecordUpdate,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> DdnsRecordRead:
    record = ddns_service.get_ddns_record(db, record_id)
    changes = payload.model_dump(exclude_unset=True)
    updated = ddns_service.update_ddns_record(db, record, changes, settings=settings)
    return _to_read(updated)


@router.patch(
    "/{record_id}/schedule",
    response_model=DdnsRecordRead,
    summary="设置自动同步",
)
def update_ddns_schedule(
    record_id: int,
    payload: DdnsScheduleUpdate,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> DdnsRecordRead:
    record = ddns_service.get_ddns_record(db, record_id)
    updated = ddns_service.set_ddns_schedule(
        db,
        record,
        enabled=payload.auto_sync_enabled,
        interval_minutes=payload.sync_interval_minutes,
        min_interval=settings.ddns_min_sync_interval_minutes,
        max_interval=settings.ddns_max_sync_interval_minutes,
    )
    return _to_read(updated)


@router.post("/{record_id}/sync", response_model=DdnsSyncResult, summary="立即同步 DDNS 记录")
def sync_ddns_record(
    record_id: int,
    payload: DdnsSyncRequest | None = None,
    db: Session = Depends(get_db),
    resolver: PublicIpResolver = Depends(get_ddns_probe_resolver),
) -> DdnsSyncResult:
    """与定时同步共用同一把锁与同一套业务逻辑，并写入一条手动任务日志。"""
    record = ddns_service.get_ddns_record(db, record_id)
    outcome = ddns_service.run_manual_ddns_sync(
        db, record, resolver, force=bool(payload.force) if payload else False
    )
    return DdnsSyncResult(
        status=outcome.status,
        ip=outcome.ip,
        previous_ip=outcome.previous_ip,
        updated=outcome.updated,
        provider=outcome.provider,
        message=outcome.message,
        error=outcome.error,
        duration_ms=outcome.duration_ms,
    )


@router.delete("/{record_id}", response_model=DdnsDeleteResult, summary="删除 DDNS 记录")
def delete_ddns_record(
    record_id: int, db: Session = Depends(get_db)
) -> DdnsDeleteResult:
    record = ddns_service.get_ddns_record(db, record_id)
    result = ddns_service.delete_ddns_record(db, record)
    return DdnsDeleteResult(record_id=result.record_id, name=result.name)