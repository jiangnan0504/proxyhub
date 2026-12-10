"""节点管理接口。"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.mixins import utcnow
from app.models.node import Node, NodeOrigin, ProxyProtocol
from app.schemas.common import Page, build_page_meta
from app.schemas.node import (
    NodeConnectivityReport,
    NodeConnectivityRequest,
    NodeConnectivityResult,
    NodeCreate,
    NodeEnabledUpdate,
    NodeImportRequest,
    NodeImportResult,
    NodeRead,
    NodeShareLink,
    NodeUpdate,
)
from app.services import node_connectivity, node_service
from app.services.errors import NotFoundError, ValidationError
from app.services.probe_reports import probe_reports
from app.services.share_link_builder import build_share_link
from app.services.share_link_parser import ShareLinkError

router = APIRouter(prefix="/nodes", tags=["节点"])

PROTOCOLS = tuple(item.value for item in ProxyProtocol)
ORIGINS = tuple(item.value for item in NodeOrigin)

CONNECTIVITY_NOTE = (
    "仅探测服务器端口是否可达（Hysteria2 使用 QUIC UDP 探测），"
    "不校验节点凭据、协议握手或实际转发能力；探测从后端所在网络发起。"
)
CONNECTIVITY_NOTE_WITH_REPORTS = (
    "优先展示本机 Clash 上报的实测结果（含 Hysteria2 / TUIC 的真实协议握手与国内网络延迟）；"
    "未上报或上报已过期的节点，才回退到服务器端口探测。"
)
LATEST_NOTE = "最近一次本机 Clash 上报的实测结果；超过有效期后自动视为过期。"


def _resolve_page_size(page_size: int | None, settings: Settings) -> int:
    resolved = page_size or settings.default_page_size
    if resolved > settings.max_page_size:
        raise ValidationError(f"每页条数不能超过 {settings.max_page_size}")
    return resolved


def _to_read(node: Node, sources: dict[int, list[str]]) -> NodeRead:
    return NodeRead(
        id=node.id,
        name=node.name,
        protocol=node.protocol,
        server=node.server,
        port=node.port,
        params=dict(node.params or {}),
        remark=node.remark,
        enabled=node.enabled,
        enabled_override=node.enabled_override,
        origin=node.origin,
        manual_override=node.manual_override,
        panel_id=node.panel_id,
        inbound_id=node.inbound_id,
        client_email=node.client_email,
        sync_state=node.sync_state,
        last_synced_at=node.last_synced_at,
        subscription_names=sources.get(node.id, []),
        created_at=node.created_at,
        updated_at=node.updated_at,
    )


@router.get("", response_model=Page[NodeRead], summary="节点列表")
def read_nodes(
    page: int = Query(1, ge=1, description="页码"),
    page_size: int | None = Query(None, ge=1, description="每页条数"),
    q: str | None = Query(None, max_length=128, description="按名称模糊搜索"),
    protocol: str | None = Query(None, description="按协议筛选"),
    enabled: bool | None = Query(None, description="按启用状态筛选"),
    origin: str | None = Query(None, description="按来源筛选：manual / subscription / panel"),
    subscription_id: int | None = Query(None, description="按提供该节点的订阅筛选"),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Page[NodeRead]:
    if protocol and protocol not in PROTOCOLS:
        raise ValidationError(f"协议必须是以下之一：{', '.join(PROTOCOLS)}")
    if origin and origin not in ORIGINS:
        raise ValidationError(f"来源必须是以下之一：{', '.join(ORIGINS)}")

    page_size_value = _resolve_page_size(page_size, settings)
    items, total = node_service.list_nodes(
        db,
        page=page,
        page_size=page_size_value,
        keyword=q,
        protocol=protocol,
        enabled=enabled,
        origin=origin,
        subscription_id=subscription_id,
    )
    sources = node_service.node_sources(db, [node.id for node in items])
    return Page[NodeRead](
        items=[_to_read(node, sources) for node in items],
        meta=build_page_meta(page=page, page_size=page_size_value, total=total),
    )


@router.post("/import", response_model=NodeImportResult, summary="分享链接批量导入")
def import_nodes(payload: NodeImportRequest, db: Session = Depends(get_db)) -> NodeImportResult:
    outcome = node_service.import_share_links(db, payload.content)
    return NodeImportResult(
        total=outcome.total,
        added=outcome.added,
        duplicate=outcome.duplicate,
        failed=outcome.failed,
        errors=outcome.errors,
    )


@router.post("/connectivity", response_model=NodeConnectivityReport, summary="测试节点连通性")
def test_node_connectivity(
    payload: NodeConnectivityRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> NodeConnectivityReport:
    nodes = list(db.scalars(select(Node).where(Node.id.in_(payload.node_ids))))
    by_id = {node.id: node for node in nodes}
    missing = [node_id for node_id in payload.node_ids if node_id not in by_id]
    if missing:
        raise NotFoundError("部分节点不存在")

    ordered_nodes = [by_id[node_id] for node_id in payload.node_ids]
    reported = {
        node_id: report
        for node_id, report in probe_reports.fresh(settings.external_probe_ttl_seconds).items()
        if node_id in by_id
    }
    server_nodes = [node for node in ordered_nodes if node.id not in reported]
    outcomes = (
        node_connectivity.probe_nodes(
            server_nodes,
            timeout=settings.connectivity_test_timeout,
            concurrency=settings.connectivity_test_concurrency,
        )
        if server_nodes
        else {}
    )

    checked_at = utcnow()
    results: list[NodeConnectivityResult] = []
    for node in ordered_nodes:
        report = reported.get(node.id)
        if report is not None:
            results.append(
                NodeConnectivityResult(
                    node_id=node.id,
                    available=report.available,
                    status=report.status,
                    latency_ms=report.latency_ms,
                    method="clash",
                    source="clash",
                    detail=report.detail,
                    checked_at=report.checked_at,
                )
            )
            continue
        outcome = outcomes[node.id]
        results.append(
            NodeConnectivityResult(
                node_id=node.id,
                available=outcome.available,
                status=outcome.status,
                latency_ms=outcome.latency_ms,
                method=outcome.method,
                source="server",
                detail=outcome.detail,
                checked_at=checked_at,
            )
        )

    return NodeConnectivityReport(
        results=results,
        checked_at=checked_at,
        note=CONNECTIVITY_NOTE_WITH_REPORTS if reported else CONNECTIVITY_NOTE,
    )


@router.get(
    "/connectivity/latest",
    response_model=NodeConnectivityReport,
    summary="最近一次本机实测结果",
)
def latest_connectivity(settings: Settings = Depends(get_settings)) -> NodeConnectivityReport:
    reports = probe_reports.fresh(settings.external_probe_ttl_seconds)
    checked_at = max((report.checked_at for report in reports.values()), default=utcnow())
    return NodeConnectivityReport(
        results=[
            NodeConnectivityResult(
                node_id=report.node_id,
                available=report.available,
                status=report.status,
                latency_ms=report.latency_ms,
                method="clash",
                source="clash",
                detail=report.detail,
                checked_at=report.checked_at,
            )
            for report in sorted(reports.values(), key=lambda item: item.node_id)
        ],
        checked_at=checked_at,
        note=LATEST_NOTE,
    )


@router.post("", response_model=NodeRead, status_code=status.HTTP_201_CREATED, summary="新增节点")
def create_node(payload: NodeCreate, db: Session = Depends(get_db)) -> NodeRead:
    node = node_service.create_node(
        db,
        name=payload.name,
        protocol=payload.protocol,
        server=payload.server,
        port=payload.port,
        params=payload.params,
        remark=payload.remark,
        enabled=payload.enabled,
    )
    return _to_read(node, {})


@router.get("/{node_id}", response_model=NodeRead, summary="节点详情")
def read_node(node_id: int, db: Session = Depends(get_db)) -> NodeRead:
    node = node_service.get_node(db, node_id)
    return _to_read(node, node_service.node_sources(db, [node.id]))


@router.get(
    "/{node_id}/share-link",
    response_model=NodeShareLink,
    summary="生成节点分享链接",
)
def read_node_share_link(node_id: int, db: Session = Depends(get_db)) -> NodeShareLink:
    """返回可直接导入客户端的分享链接；链接内含节点凭据，仅限已认证的管理界面调用。"""
    node = node_service.get_node(db, node_id)
    try:
        link = build_share_link(node)
    except ShareLinkError as exc:
        raise ValidationError(f"无法生成分享链接：{exc.message}") from exc
    return NodeShareLink(node_id=node.id, name=node.name, protocol=node.protocol, link=link)


@router.patch("/{node_id}", response_model=NodeRead, summary="编辑节点")
def update_node(node_id: int, payload: NodeUpdate, db: Session = Depends(get_db)) -> NodeRead:
    node = node_service.get_node(db, node_id)
    updated = node_service.update_node(
        db,
        node,
        name=payload.name,
        protocol=payload.protocol,
        server=payload.server,
        port=payload.port,
        params=payload.params,
        remark=payload.remark if "remark" in payload.model_fields_set else node_service.UNSET,
        enabled=payload.enabled,
    )
    return _to_read(updated, node_service.node_sources(db, [updated.id]))


@router.patch("/{node_id}/enabled", response_model=NodeRead, summary="修改节点启用状态")
def update_node_enabled(node_id: int, payload: NodeEnabledUpdate, db: Session = Depends(get_db)) -> NodeRead:
    node = node_service.get_node(db, node_id)
    updated = node_service.set_node_enabled(db, node, payload.enabled)
    return _to_read(updated, node_service.node_sources(db, [updated.id]))


@router.delete("/{node_id}", status_code=status.HTTP_204_NO_CONTENT, summary="删除节点")
def delete_node(node_id: int, db: Session = Depends(get_db)) -> Response:
    node = node_service.get_node(db, node_id)
    node_service.delete_node(db, node)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
