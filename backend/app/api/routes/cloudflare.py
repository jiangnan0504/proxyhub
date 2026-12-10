"""Cloudflare A 记录管理接口。

全部注册在管理分组下，要求管理员认证。接口只返回脱敏后的状态：
Token 仅可写入，永不回显；错误信息统一经过脱敏。
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.cloudflare_connection import CloudflareConnection, CloudflareOperation
from app.schemas.cloudflare import (
    CloudflareApplyItem,
    CloudflareApplyRead,
    CloudflareApplyRequest,
    CloudflareBatchRequest,
    CloudflareConnectionDeleteResult,
    CloudflareConnectionRead,
    CloudflareConnectionUpsert,
    CloudflareDeletePreviewRead,
    CloudflareDeletePreviewRequest,
    CloudflareDeleteRead,
    CloudflareDeleteRequest,
    CloudflareOperationList,
    CloudflareOperationRead,
    CloudflarePreviewRead,
    CloudflareRecordCreate,
    CloudflareRecordRead,
    CloudflareVerifyResult,
)
from app.schemas.common import Page, build_page_meta
from app.services import cloudflare_service
from app.services.cloudflare_service import CloudflareClient
from app.services.errors import ValidationError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/cloudflare", tags=["Cloudflare DNS"])


def get_cloudflare_client(settings: Settings = Depends(get_settings)) -> CloudflareClient:
    """可被测试替换的客户端依赖。"""
    return CloudflareClient(
        settings.cloudflare_api_base, settings.cloudflare_api_timeout
    )


def _connection_read(
    connection: CloudflareConnection | None, settings: Settings
) -> CloudflareConnectionRead:
    if connection is None:
        fallback = (settings.cloudflare_zone_name or "").strip().lower().rstrip(".")
        return CloudflareConnectionRead(
            zone_name=fallback if "." in fallback else "",
            zone_id=None,
            token_configured=False,
            verified_at=None,
            last_error=None,
        )
    return CloudflareConnectionRead(
        zone_name=connection.zone_name,
        zone_id=connection.zone_id,
        token_configured=bool(connection.api_token),
        verified_at=connection.verified_at,
        last_error=connection.last_error,
        created_at=connection.created_at,
        updated_at=connection.updated_at,
    )


def _operation_read(operation: CloudflareOperation) -> CloudflareOperationRead:
    return CloudflareOperationRead(
        id=operation.id,
        action=operation.action,
        status=operation.status,
        zone_name=operation.zone_name,
        record_count=operation.record_count,
        success_count=operation.success_count,
        failed_count=operation.failed_count,
        details=operation.details or [],
        error=operation.error,
        created_at=operation.created_at,
    )


def _record_read(item: dict) -> CloudflareRecordRead:
    return CloudflareRecordRead(
        id=str(item.get("id", "")),
        name=str(item.get("name", "")),
        type=str(item.get("type", "A")),
        content=str(item.get("content", "")),
        proxied=bool(item.get("proxied")),
        ttl=int(item.get("ttl") or 1),
        comment=item.get("comment"),
        created_on=item.get("created_on"),
        modified_on=item.get("modified_on"),
    )


@router.get("/connection", response_model=CloudflareConnectionRead, summary="读取 Cloudflare 连接状态")
def read_connection(
    db: Session = Depends(get_db), settings: Settings = Depends(get_settings)
) -> CloudflareConnectionRead:
    return _connection_read(cloudflare_service.get_connection(db), settings)


@router.put("/connection", response_model=CloudflareConnectionRead, summary="保存或轮换 API Token")
def save_connection(
    payload: CloudflareConnectionUpsert,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> CloudflareConnectionRead:
    zone_name = (payload.zone_name or "").strip()
    if not zone_name:
        existing = cloudflare_service.get_connection(db)
        zone_name = existing.zone_name if existing else (settings.cloudflare_zone_name or "")
    if not zone_name.strip():
        raise ValidationError("请填写要管理的 Cloudflare Zone 名称，例如 example.com")
    zone_name = cloudflare_service.normalize_zone_name(zone_name)
    connection = cloudflare_service.save_token(
        db, token=payload.api_token, zone_name=zone_name
    )
    return _connection_read(connection, settings)


@router.post(
    "/connection/verify",
    response_model=CloudflareVerifyResult,
    summary="校验 Token 并解析 Zone ID",
)
def verify_connection(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client: CloudflareClient = Depends(get_cloudflare_client),
) -> CloudflareVerifyResult:
    connection = cloudflare_service.get_connection(db)
    if connection is None:
        raise ValidationError("请先配置 Cloudflare API Token")
    verified = cloudflare_service.verify_connection(db, connection, client, settings)
    return CloudflareVerifyResult(
        connection=_connection_read(verified, settings),
        message=f"Token 校验通过，已解析 Zone {verified.zone_name}",
    )


@router.delete(
    "/connection",
    response_model=CloudflareConnectionDeleteResult,
    summary="删除已保存的 Cloudflare 配置",
)
def delete_connection(db: Session = Depends(get_db)) -> CloudflareConnectionDeleteResult:
    cloudflare_service.delete_connection(db)
    return CloudflareConnectionDeleteResult(
        deleted=True, message="Cloudflare API Token 与 Zone 配置已删除"
    )


@router.get("/records", response_model=Page[CloudflareRecordRead], summary="A 记录列表")
def read_records(
    page: int = Query(1, ge=1),
    page_size: int | None = Query(None, ge=1),
    name: str | None = Query(None, max_length=255, description="按名称包含匹配"),
    content: str | None = Query(None, max_length=64, description="按 IPv4 包含匹配"),
    proxied: bool | None = Query(None, description="按橙云状态筛选"),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client: CloudflareClient = Depends(get_cloudflare_client),
) -> Page[CloudflareRecordRead]:
    page_size_value = page_size or settings.default_page_size
    if page_size_value > settings.max_page_size:
        raise ValidationError(f"每页条数不能超过 {settings.max_page_size}")

    items, total = cloudflare_service.list_records(
        db,
        client,
        settings,
        page=page,
        page_size=page_size_value,
        name=name,
        content=content,
        proxied=proxied,
    )
    return Page[CloudflareRecordRead](
        items=[_record_read(item) for item in items],
        meta=build_page_meta(page=page, page_size=page_size_value, total=total),
    )


@router.post(
    "/records",
    response_model=CloudflareRecordRead,
    status_code=status.HTTP_201_CREATED,
    summary="新增单条 A 记录",
)
def create_record(
    payload: CloudflareRecordCreate,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client: CloudflareClient = Depends(get_cloudflare_client),
) -> CloudflareRecordRead:
    record, _operation = cloudflare_service.create_a_record(
        db,
        client,
        settings,
        name=payload.name,
        content=payload.content,
        ttl=payload.ttl,
        proxied=payload.proxied,
        comment=payload.comment,
    )
    return _record_read(record)


@router.post(
    "/records/delete-preview",
    response_model=CloudflareDeletePreviewRead,
    summary="读取待删除 A 记录快照（不会删除）",
)
def preview_delete_record(
    payload: CloudflareDeletePreviewRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client: CloudflareClient = Depends(get_cloudflare_client),
) -> CloudflareDeletePreviewRead:
    preview = cloudflare_service.preview_delete(
        db, client, settings, record_id=payload.record_id
    )
    return CloudflareDeletePreviewRead(
        preview_token=preview["preview_token"],
        zone_name=preview["zone_name"],
        record=_record_read(preview["record"]),
    )


@router.post(
    "/records/delete",
    response_model=CloudflareDeleteRead,
    summary="删除单条 A 记录（需要快照预览令牌与二次确认）",
)
def delete_record(
    payload: CloudflareDeleteRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client: CloudflareClient = Depends(get_cloudflare_client),
) -> CloudflareDeleteRead:
    operation, record = cloudflare_service.delete_a_record(
        db,
        client,
        settings,
        record_id=payload.record_id,
        preview_token=payload.preview_token,
        confirm=payload.confirm,
    )
    return CloudflareDeleteRead(
        operation_id=operation.id,
        status=operation.status,
        message="A 记录已删除",
        record_id=record["id"],
        record_name=record["name"],
    )


@router.post(
    "/records/preview",
    response_model=CloudflarePreviewRead,
    summary="预览批量修改（不会写入 Cloudflare）",
)
def preview_records(
    payload: CloudflareBatchRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client: CloudflareClient = Depends(get_cloudflare_client),
) -> CloudflarePreviewRead:
    preview = cloudflare_service.build_preview(
        db,
        client,
        settings,
        record_ids=payload.record_ids,
        changes=payload.changes.model_dump(exclude_unset=True),
    )
    return CloudflarePreviewRead(**preview)


@router.post(
    "/records/apply",
    response_model=CloudflareApplyRead,
    status_code=status.HTTP_200_OK,
    summary="执行批量修改（需要预览令牌与二次确认）",
)
def apply_records(
    payload: CloudflareApplyRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client: CloudflareClient = Depends(get_cloudflare_client),
) -> CloudflareApplyRead:
    operation, results = cloudflare_service.apply_changes(
        db,
        client,
        settings,
        record_ids=payload.record_ids,
        changes=payload.changes.model_dump(exclude_unset=True),
        preview_token=payload.preview_token,
        confirm=payload.confirm,
    )
    messages = {
        "success": "批量修改已完成",
        "partial": "批量修改部分成功，请检查失败记录",
        "failed": "批量修改失败",
    }
    return CloudflareApplyRead(
        operation_id=operation.id,
        status=operation.status,
        message=messages.get(operation.status, "批量修改已结束"),
        applied_count=operation.success_count,
        failed_count=operation.failed_count,
        items=[
            CloudflareApplyItem(
                id=item["id"],
                name=item["name"],
                status=item["status"],
                error=item.get("error"),
            )
            for item in results
        ],
    )


@router.get(
    "/operations",
    response_model=CloudflareOperationList,
    summary="最近的 Cloudflare 批量操作审计",
)
def read_operations(
    limit: int = Query(20, ge=1, le=100), db: Session = Depends(get_db)
) -> CloudflareOperationList:
    return CloudflareOperationList(
        items=[
            _operation_read(item)
            for item in cloudflare_service.list_operations(db, limit=limit)
        ]
    )
