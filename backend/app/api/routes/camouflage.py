"""Reality 混淆网页管理接口。"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.vps import VpsCamouflageSite, VpsCertificate, VpsServer
from app.schemas.camouflage import (
    CamouflageSiteLaunch,
    CamouflageSiteRead,
    CamouflageSiteUpdate,
    CamouflageVerificationRead,
)
from app.schemas.vps import OperationAccepted
from app.services.errors import NotFoundError
from app.services.vps import camouflage

router = APIRouter(prefix="/camouflage", tags=["混淆网页"])


def _read(db: Session, site: VpsCamouflageSite) -> CamouflageSiteRead:
    server = db.get(VpsServer, site.server_id)
    certificate = db.get(VpsCertificate, site.certificate_id)
    if server is None or certificate is None:
        raise NotFoundError("混淆网页关联的服务器或证书不存在")
    return camouflage.site_read(site, server=server, certificate=certificate)


@router.get("/sites", response_model=list[CamouflageSiteRead], summary="混淆网页列表")
def list_sites(
    server_id: int | None = Query(default=None, gt=0),
    db: Session = Depends(get_db),
) -> list[CamouflageSiteRead]:
    return [
        _read(db, site)
        for site in camouflage.list_sites(db, server_id=server_id)
    ]


@router.get(
    "/sites/{site_id}",
    response_model=CamouflageSiteRead,
    summary="混淆网页详情",
)
def read_site(site_id: int, db: Session = Depends(get_db)) -> CamouflageSiteRead:
    return _read(db, camouflage.get_site(db, site_id))


@router.post(
    "/sites",
    response_model=OperationAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    summary="部署或更新混淆网页",
)
def deploy_site(
    payload: CamouflageSiteLaunch,
    db: Session = Depends(get_db),
) -> OperationAccepted:
    operation = camouflage.start_deploy(db, payload)
    return OperationAccepted(operation_id=operation.id, status=operation.status)


@router.post(
    "/sites/{site_id}/redeploy",
    response_model=OperationAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    summary="使用当前设置重新部署",
)
def redeploy_site(
    site_id: int,
    payload: CamouflageSiteUpdate | None = None,
    db: Session = Depends(get_db),
) -> OperationAccepted:
    site = camouflage.get_site(db, site_id)
    operation = camouflage.redeploy_site(db, site, payload)
    return OperationAccepted(operation_id=operation.id, status=operation.status)


@router.post(
    "/sites/{site_id}/verify",
    response_model=CamouflageVerificationRead,
    summary="实测证书、网页、DNS 与 Reality 回落",
)
def verify_site(
    site_id: int,
    response: Response,
    db: Session = Depends(get_db),
) -> CamouflageVerificationRead:
    site = camouflage.get_site(db, site_id)
    response.headers["Cache-Control"] = "no-store"
    return camouflage.verify_camouflage_site(db, site, persist=True)


@router.delete(
    "/sites/{site_id}",
    response_model=OperationAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    summary="移除混淆网页配置",
)
def remove_site(
    site_id: int,
    db: Session = Depends(get_db),
) -> OperationAccepted:
    site = camouflage.get_site(db, site_id)
    operation = camouflage.start_remove(db, site)
    return OperationAccepted(operation_id=operation.id, status=operation.status)
