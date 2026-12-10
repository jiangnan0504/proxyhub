"""本机 Clash 实测结果上报接口。

这些接口注册在公开路由下（不走管理员 Bearer 令牌），改用独立的
``PROXYHUB_CLASH_REPORT_TOKEN`` 共享令牌认证，便于在国内电脑上定时运行
一个轻量脚本。令牌未配置时接口整体返回 503，不会退化成匿名可写。
"""

from __future__ import annotations

import secrets

from fastapi import APIRouter, Depends, Header
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.mixins import utcnow
from app.models.node import Node
from app.schemas.node import (
    NodeProbeTarget,
    NodeProbeTargets,
    ProbeReportAck,
    ProbeReportRequest,
)
from app.services.errors import ReportUnavailableError, UnauthorizedError
from app.services.probe_reports import ReportedProbe, probe_reports

router = APIRouter(prefix="/nodes", tags=["节点实测上报"])

REPORT_TOKEN_HEADER = "X-ProxyHub-Report-Token"
REPORT_TOKEN_MISSING = (
    "实测上报未启用：请在服务端设置 PROXYHUB_CLASH_REPORT_TOKEN 后重启后端"
)
REPORT_TOKEN_INVALID = "实测上报令牌无效"


def _require_report_token(token: str | None, settings: Settings) -> None:
    configured = (settings.clash_report_token or "").strip()
    if not configured:
        raise ReportUnavailableError(REPORT_TOKEN_MISSING)
    if not token or not secrets.compare_digest(token, configured):
        raise UnauthorizedError(REPORT_TOKEN_INVALID)


@router.get("/probe-targets", response_model=NodeProbeTargets, summary="探针目标列表")
def read_probe_targets(
    x_proxyhub_report_token: str | None = Header(default=None, alias=REPORT_TOKEN_HEADER),
    settings: Settings = Depends(get_settings),
    db: Session = Depends(get_db),
) -> NodeProbeTargets:
    """返回可用于上报的节点 id 与名称（不含地址与凭据）。"""
    _require_report_token(x_proxyhub_report_token, settings)
    nodes = list(db.scalars(select(Node).order_by(Node.id)))
    return NodeProbeTargets(items=[NodeProbeTarget(id=node.id, name=node.name) for node in nodes])


@router.post(
    "/connectivity/report",
    response_model=ProbeReportAck,
    status_code=200,
    summary="上报本机 Clash 实测结果",
)
def report_connectivity(
    payload: ProbeReportRequest,
    x_proxyhub_report_token: str | None = Header(default=None, alias=REPORT_TOKEN_HEADER),
    settings: Settings = Depends(get_settings),
    db: Session = Depends(get_db),
) -> ProbeReportAck:
    """接收本机 Clash 的延迟结果，供管理界面优先展示。"""
    _require_report_token(x_proxyhub_report_token, settings)

    node_ids = sorted({item.node_id for item in payload.results})
    existing = set(db.scalars(select(Node.id).where(Node.id.in_(node_ids))))
    checked_at = utcnow()
    accepted = [
        ReportedProbe(
            node_id=item.node_id,
            available=item.available,
            latency_ms=item.latency_ms,
            status=item.status,
            detail=item.detail,
            source=payload.source,
            checked_at=checked_at,
        )
        for item in payload.results
        if item.node_id in existing
    ]
    probe_reports.record(accepted)
    return ProbeReportAck(
        accepted=len(accepted),
        ignored=len(payload.results) - len(accepted),
        checked_at=checked_at,
    )
