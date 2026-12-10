"""机场订阅接口。"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.subscription import Subscription
from app.schemas.common import Page, build_page_meta
from app.schemas.subscription import (
    SubscriptionCreate,
    SubscriptionDeleteResult,
    SubscriptionRead,
    SubscriptionRefreshResult,
    SubscriptionUpdate,
    SubscriptionUrlRead,
)
from app.schemas.task import SubscriptionScheduleUpdate
from app.services import subscription_service, task_service
from app.services.errors import ValidationError
from app.services.subscription_fetcher import SubscriptionFetcher, get_subscription_fetcher

router = APIRouter(prefix="/subscriptions", tags=["机场订阅"])


def _to_read(subscription: Subscription) -> SubscriptionRead:
    return SubscriptionRead(
        id=subscription.id,
        name=subscription.name,
        url_masked=subscription_service.masked_url(subscription),
        enabled=subscription.enabled,
        last_refresh_at=subscription.last_refresh_at,
        last_refresh_status=subscription.last_refresh_status,
        last_error=subscription.last_error,
        node_count=subscription.node_count,
        last_added=subscription.last_added,
        last_updated=subscription.last_updated,
        last_removed=subscription.last_removed,
        last_duplicate=subscription.last_duplicate,
        last_failed=subscription.last_failed,
        auto_refresh_enabled=subscription.auto_refresh_enabled,
        auto_refresh_interval_minutes=subscription.auto_refresh_interval_minutes,
        next_refresh_at=subscription.next_refresh_at,
        created_at=subscription.created_at,
        updated_at=subscription.updated_at,
    )


@router.get("", response_model=Page[SubscriptionRead], summary="订阅列表")
def read_subscriptions(
    page: int = Query(1, ge=1),
    page_size: int | None = Query(None, ge=1),
    enabled: bool | None = Query(None, description="按启用状态筛选"),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Page[SubscriptionRead]:
    page_size_value = page_size or settings.default_page_size
    if page_size_value > settings.max_page_size:
        raise ValidationError(f"每页条数不能超过 {settings.max_page_size}")

    items, total = subscription_service.list_subscriptions(
        db, page=page, page_size=page_size_value, enabled=enabled
    )
    return Page[SubscriptionRead](
        items=[_to_read(item) for item in items],
        meta=build_page_meta(page=page, page_size=page_size_value, total=total),
    )


@router.post("", response_model=SubscriptionRead, status_code=status.HTTP_201_CREATED, summary="新增订阅")
def create_subscription(payload: SubscriptionCreate, db: Session = Depends(get_db)) -> SubscriptionRead:
    subscription = subscription_service.create_subscription(
        db, name=payload.name, url=payload.url, enabled=payload.enabled
    )
    return _to_read(subscription)


@router.get("/{subscription_id}", response_model=SubscriptionRead, summary="订阅详情")
def read_subscription(subscription_id: int, db: Session = Depends(get_db)) -> SubscriptionRead:
    return _to_read(subscription_service.get_subscription(db, subscription_id))


@router.patch("/{subscription_id}", response_model=SubscriptionRead, summary="编辑订阅")
def update_subscription(
    subscription_id: int, payload: SubscriptionUpdate, db: Session = Depends(get_db)
) -> SubscriptionRead:
    subscription = subscription_service.get_subscription(db, subscription_id)
    updated = subscription_service.update_subscription(
        db, subscription, name=payload.name, url=payload.url, enabled=payload.enabled
    )
    return _to_read(updated)


@router.get("/{subscription_id}/url", response_model=SubscriptionUrlRead, summary="查看完整订阅地址")
def read_subscription_url(subscription_id: int, db: Session = Depends(get_db)) -> SubscriptionUrlRead:
    """仅在用户主动点击“显示完整地址”时调用；默认接口不会返回完整地址。"""
    subscription = subscription_service.get_subscription(db, subscription_id)
    return SubscriptionUrlRead(url=subscription.url)


@router.patch(
    "/{subscription_id}/schedule",
    response_model=SubscriptionRead,
    summary="设置自动刷新",
)
def update_subscription_schedule(
    subscription_id: int,
    payload: SubscriptionScheduleUpdate,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> SubscriptionRead:
    """启用/停用自动刷新或修改刷新周期。

    计划时间保存在数据库里，调度器据此在应用重启后恢复运行；
    立即执行并不会触发刷新，下一次刷新时间从"上次刷新时间 + 周期"起算。
    """
    subscription = subscription_service.get_subscription(db, subscription_id)
    updated = task_service.set_subscription_schedule(
        db,
        subscription,
        enabled=payload.auto_refresh_enabled,
        interval_minutes=payload.auto_refresh_interval_minutes,
        min_interval_minutes=settings.min_auto_refresh_interval_minutes,
        max_interval_minutes=settings.max_auto_refresh_interval_minutes,
    )
    return _to_read(updated)


@router.post("/{subscription_id}/refresh", response_model=SubscriptionRefreshResult, summary="手动刷新订阅")
def refresh_subscription(
    subscription_id: int,
    db: Session = Depends(get_db),
    fetcher: SubscriptionFetcher = Depends(get_subscription_fetcher),
    settings: Settings = Depends(get_settings),
) -> SubscriptionRefreshResult:
    """手动刷新订阅。

    与定时刷新共用同一把互斥锁和同一套业务逻辑，并写入一条 trigger=manual 的任务日志。
    """
    subscription = subscription_service.get_subscription(db, subscription_id)
    outcome = task_service.run_manual_refresh(db, subscription, fetcher, settings=settings)
    return SubscriptionRefreshResult(
        status=outcome.status,
        added=outcome.added,
        updated=outcome.updated,
        removed=outcome.removed,
        duplicate=outcome.duplicate,
        failed=outcome.failed,
        node_count=outcome.node_count,
        parsed_total=outcome.parsed_total,
        duration_ms=outcome.duration_ms,
        error=outcome.error,
        message=outcome.message,
    )


@router.delete("/{subscription_id}", response_model=SubscriptionDeleteResult, summary="删除订阅")
def delete_subscription(
    subscription_id: int,
    delete_nodes: bool = Query(
        True,
        description="是否删除仅由该订阅提供且非手动维护的节点；手动节点与其他订阅共享的节点始终保留",
    ),
    db: Session = Depends(get_db),
) -> SubscriptionDeleteResult:
    subscription = subscription_service.get_subscription(db, subscription_id)
    outcome = subscription_service.delete_subscription(db, subscription, delete_nodes=delete_nodes)
    return SubscriptionDeleteResult(
        removed_nodes=outcome.removed_nodes,
        kept_nodes=outcome.kept_nodes,
    )
