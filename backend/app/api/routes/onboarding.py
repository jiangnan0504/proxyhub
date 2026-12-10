"""首次部署七步引导接口。"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.vps import VpsOperation
from app.schemas.onboarding import (
    OnboardingBootstrapRead,
    OnboardingCloudflareRead,
    OnboardingCloudflareRequest,
    OnboardingDomainsRead,
    OnboardingDomainsRequest,
    OnboardingFinishRead,
    OnboardingLocalServerRequest,
    OnboardingNodeRead,
    OnboardingOperationRead,
    OnboardingServerRead,
    OnboardingStatusRead,
)
from app.services import onboarding_service
from app.services.errors import NotFoundError

public_router = APIRouter(prefix="/onboarding", tags=["首次部署引导"])
protected_router = APIRouter(
    prefix="/onboarding",
    tags=["首次部署引导"],
    dependencies=[Depends(require_admin)],
)


@public_router.get(
    "/bootstrap",
    response_model=OnboardingBootstrapRead,
    summary="读取首次引导状态",
)
def read_onboarding_bootstrap(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> OnboardingBootstrapRead:
    return OnboardingBootstrapRead(**onboarding_service.build_bootstrap(db, settings))


@protected_router.get(
    "/status",
    response_model=OnboardingStatusRead,
    summary="读取七步引导进度",
)
def read_onboarding_status(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> OnboardingStatusRead:
    return OnboardingStatusRead(**onboarding_service.build_status(db, settings))


@protected_router.post(
    "/domains",
    response_model=OnboardingDomainsRead,
    summary="保存主域名并生成管理域名",
)
def save_onboarding_domains(
    payload: OnboardingDomainsRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> OnboardingDomainsRead:
    return OnboardingDomainsRead(
        **onboarding_service.configure_domains(
            db,
            settings,
            zone_name=payload.zone_name,
            hub_prefix=payload.hub_prefix,
        )
    )


@protected_router.post(
    "/cloudflare",
    response_model=OnboardingCloudflareRead,
    summary="连接 Cloudflare 并自动创建 DNS 记录",
)
def connect_onboarding_cloudflare(
    payload: OnboardingCloudflareRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> OnboardingCloudflareRead:
    return OnboardingCloudflareRead(
        **onboarding_service.connect_cloudflare(
            db, settings, api_token=payload.api_token
        )
    )


@protected_router.post(
    "/server/local",
    response_model=OnboardingServerRead,
    summary="自动登记当前服务器",
)
def register_onboarding_server(
    payload: OnboardingLocalServerRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> OnboardingServerRead:
    return OnboardingServerRead(
        **onboarding_service.register_local_server(
            db,
            settings,
            username=payload.username,
            password=payload.password,
            port=payload.port,
            host=payload.host,
        )
    )


@protected_router.post(
    "/panel/install",
    response_model=OnboardingOperationRead,
    summary="自动安装 3x-ui",
)
def install_onboarding_panel(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> OnboardingOperationRead:
    return OnboardingOperationRead(
        **onboarding_service.install_panel(db, settings)
    )


@protected_router.post(
    "/certificate/issue",
    response_model=OnboardingOperationRead,
    summary="自动签发管理域名证书",
)
def issue_onboarding_certificate(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> OnboardingOperationRead:
    return OnboardingOperationRead(
        **onboarding_service.issue_certificate(db, settings)
    )


@protected_router.post(
    "/node/generate",
    response_model=OnboardingNodeRead,
    summary="自动生成 VLESS Reality 节点",
)
def generate_onboarding_node(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> OnboardingNodeRead:
    return OnboardingNodeRead(
        **onboarding_service.generate_node(db, settings)
    )


@protected_router.post(
    "/finish",
    response_model=OnboardingFinishRead,
    summary="切换 HTTPS 并生成 Clash Verge 订阅",
)
def finish_onboarding(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> OnboardingFinishRead:
    return OnboardingFinishRead(
        **onboarding_service.finish(db, settings)
    )


@protected_router.get(
    "/operations/{operation_id}",
    response_model=OnboardingOperationRead,
    summary="读取引导任务进度",
)
def read_onboarding_operation(
    operation_id: int,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> OnboardingOperationRead:
    operation = db.get(VpsOperation, operation_id)
    if operation is None:
        raise NotFoundError("引导任务不存在")
    return OnboardingOperationRead(
        operation_id=operation.id,
        action=operation.action,
        status=operation.status,
        error=operation.error,
        result=operation.result or {},
        steps=operation.steps or [],
        onboarding=onboarding_service.build_status(db, settings),
    )
