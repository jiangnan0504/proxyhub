"""证书管理接口（方案 A）。

只管理 3x-ui 面板、TLS 入站、Hysteria2 pin 与 Mihomo 配置；
不访问 1Panel/OpenResty 等外部反向代理。
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.vps import VpsCamouflageSite, VpsCertificate, VpsPanel, VpsServer
from app.schemas.certificates import (
    CertificateBindingRead,
    CertificateCheckRead,
    CertificateDetailRead,
    CertificateIssueRequest,
    CertificateRead,
    CertificateSummary,
    CertificateUpdate,
)
from app.schemas.vps import OperationAccepted
from app.services.errors import ConflictError, NotFoundError, ValidationError
from app.services.vps import certificate_manager, installer, service

router = APIRouter(prefix="/certificates", tags=["证书管理"])


def _read(db: Session, certificate: VpsCertificate) -> CertificateRead:
    base = service.certificate_read(certificate)
    server = db.get(VpsServer, certificate.server_id)
    panel = db.get(VpsPanel, certificate.panel_id) if certificate.panel_id else None
    return CertificateRead(
        **base.model_dump(),
        server_name=server.name if server else None,
        server_host=server.host if server else None,
        panel_domain=panel.domain if panel else None,
        panel_port=panel.port if panel else None,
    )


def _get(db: Session, certificate_id: int) -> VpsCertificate:
    return service.get_certificate(db, certificate_id)


@router.get("", response_model=list[CertificateRead], summary="证书列表")
def list_certificates(db: Session = Depends(get_db)) -> list[CertificateRead]:
    rows = db.scalars(
        select(VpsCertificate).order_by(VpsCertificate.not_after, VpsCertificate.id)
    ).all()
    return [_read(db, item) for item in rows]


@router.get("/summary", response_model=CertificateSummary, summary="证书概览")
def read_summary(db: Session = Depends(get_db)) -> CertificateSummary:
    rows = db.scalars(select(VpsCertificate)).all()
    summary = CertificateSummary(total=len(rows))
    for certificate in rows:
        effective = service.effective_certificate_status(
            certificate.status, certificate.not_after
        )
        if effective == "active":
            summary.active += 1
        elif effective == "expiring":
            summary.expiring += 1
        elif effective == "expired":
            summary.expired += 1
        elif effective == "failed":
            summary.failed += 1
        if certificate.provider == "external":
            summary.external += 1
        else:
            summary.managed += 1
    return summary


@router.post(
    "/issue",
    response_model=OperationAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    summary="签发/接管证书",
)
def issue_certificate(
    payload: CertificateIssueRequest, db: Session = Depends(get_db)
) -> OperationAccepted:
    server = service.get_server(db, payload.server_id)
    operation = installer.start_issue(
        db,
        server,
        domain=payload.domain,
        email=payload.email,
        staging=payload.staging,
        bind=payload.bind,
    )
    return OperationAccepted(operation_id=operation.id, status=operation.status)


@router.get("/{certificate_id}", response_model=CertificateDetailRead, summary="证书详情")
def read_certificate(
    certificate_id: int,
    include_bindings: bool = True,
    db: Session = Depends(get_db),
) -> CertificateDetailRead:
    certificate = _get(db, certificate_id)
    bindings = None
    if include_bindings:
        try:
            bindings = CertificateBindingRead(**certificate_manager.inspect_bindings(db, certificate))
        except Exception as exc:  # noqa: BLE001 - 详情页仍应能打开
            bindings = CertificateBindingRead(warnings=[f"读取绑定状态失败：{type(exc).__name__}"])
    return CertificateDetailRead(certificate=_read(db, certificate), bindings=bindings)


@router.post(
    "/{certificate_id}/check",
    response_model=CertificateCheckRead,
    summary="立即检查证书",
)
def check_certificate(
    certificate_id: int, db: Session = Depends(get_db)
) -> CertificateCheckRead:
    certificate = _get(db, certificate_id)
    outcome = certificate_manager.check_certificate(db, certificate)
    return CertificateCheckRead(
        certificate_id=outcome.certificate_id,
        changed=outcome.changed,
        needs_renewal=outcome.needs_renewal,
        days_remaining=outcome.days_remaining,
        not_after=outcome.not_after,
        error=outcome.error,
    )


@router.post(
    "/{certificate_id}/renew",
    response_model=OperationAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    summary="立即续期并同步",
)
def renew_certificate(
    certificate_id: int, db: Session = Depends(get_db)
) -> OperationAccepted:
    certificate = _get(db, certificate_id)
    if certificate.provider == "external":
        raise ConflictError("该证书由外部工具维护；请先使用「签发/接管」交给 ProxyHub 管理")
    operation = installer.start_renew(db, certificate, force=True)
    return OperationAccepted(operation_id=operation.id, status=operation.status)


@router.post(
    "/{certificate_id}/sync",
    response_model=OperationAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    summary="一键同步所有消费方",
)
def sync_certificate(
    certificate_id: int, db: Session = Depends(get_db)
) -> OperationAccepted:
    certificate = _get(db, certificate_id)
    if certificate.provider == "external":
        raise ConflictError("外部证书不能由 ProxyHub 同步；请先使用「签发/接管」交给 ProxyHub 管理")
    operation = installer.start_sync(db, certificate)
    return OperationAccepted(operation_id=operation.id, status=operation.status)


@router.patch("/{certificate_id}", response_model=CertificateRead, summary="修改证书设置")
def update_certificate(
    certificate_id: int,
    payload: CertificateUpdate,
    db: Session = Depends(get_db),
) -> CertificateRead:
    certificate = _get(db, certificate_id)
    if not payload.auto_renew:
        camouflage_site = db.scalar(
            select(VpsCamouflageSite).where(
                VpsCamouflageSite.certificate_id == certificate.id
            )
        )
        if camouflage_site is not None:
            raise ConflictError(
                "该证书正在为混淆网页提供 HTTPS；不能关闭自动续期"
            )
    if payload.auto_renew and certificate.provider == "external":
        raise ValidationError("外部证书不能由 ProxyHub 自动续期；请先签发/接管")
    certificate.auto_renew = payload.auto_renew
    db.commit()
    db.refresh(certificate)
    return _read(db, certificate)


@router.get(
    "/{certificate_id}/bindings",
    response_model=CertificateBindingRead,
    summary="查看消费方同步状态",
)
def read_bindings(
    certificate_id: int, db: Session = Depends(get_db)
) -> CertificateBindingRead:
    certificate = _get(db, certificate_id)
    return CertificateBindingRead(**certificate_manager.inspect_bindings(db, certificate))
