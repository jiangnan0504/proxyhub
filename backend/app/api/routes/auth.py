"""管理员注册、登录与凭据管理。

首次部署时 ``admin_users`` 为空，前端展示一次性注册入口；创建成功后入口永久关闭。
旧部署仍可使用 ``PROXYHUB_ADMIN_PASSWORD`` 登录；若已配置该变量，首次注册必须同时
提供该部署口令，避免公网实例被他人抢先注册。
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.core.config import Settings, get_settings
from app.core.security import TokenClaims, issue_token, verify_password
from app.db.session import get_db
from app.models.admin_user import AdminUser
from app.schemas.auth import (
    AdminProfileRead,
    AdminProfileUpdate,
    AdminProfileUpdateResult,
    AdminRegisterRequest,
    BootstrapStatus,
    LoginRequest,
    LoginResponse,
    SessionResponse,
)
from app.services import admin_auth_service
from app.services.errors import AuthUnavailableError, NotFoundError, UnauthorizedError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["认证"])

INVALID_CREDENTIALS_MESSAGE = "用户名或密码不正确"


def _profile_read(user: AdminUser) -> AdminProfileRead:
    return AdminProfileRead(
        id=user.id,
        username=user.username,
        credential_version=user.credential_version,
        last_login_at=user.last_login_at,
        created_at=user.created_at,
        updated_at=user.updated_at,
    )


def _login_response(
    user: AdminUser | None,
    token: str,
    claims: TokenClaims,
    username: str,
) -> LoginResponse:
    return LoginResponse(
        token=token,
        expires_in=claims.expires_at - claims.issued_at,
        expires_at=claims.expires_at,
        username=username,
    )


@router.get("/bootstrap", response_model=BootstrapStatus, summary="首次注册状态")
def read_bootstrap(
    db: Session = Depends(get_db), settings: Settings = Depends(get_settings)
) -> BootstrapStatus:
    user = admin_auth_service.get_admin(db)
    return BootstrapStatus(
        registration_required=user is None,
        legacy_login_available=bool(user is None and settings.auth_enabled),
        registration_requires_bootstrap_password=bool(
            user is None and settings.auth_enabled
        ),
    )


@router.post("/register", response_model=LoginResponse, summary="首次注册管理员")
def register_admin(
    payload: AdminRegisterRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> LoginResponse:
    user = admin_auth_service.create_admin(
        db,
        username=payload.username,
        password=payload.password,
        bootstrap_password=payload.bootstrap_password,
        settings=settings,
    )
    token, claims = admin_auth_service.issue_token_for_user(settings, user)
    logger.info("管理员首次注册完成：username=%s", user.username)
    return _login_response(user, token, claims, user.username)


@router.post("/login", response_model=LoginResponse, summary="管理员登录")
def login(
    payload: LoginRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> LoginResponse:
    user = admin_auth_service.get_admin(db)
    if user is not None:
        if not (payload.username or "").strip():
            # 数据库管理员模式下必须明确用户名，避免误用旧口令。
            raise UnauthorizedError("请输入用户名和密码")
        if (
            payload.username.strip() != user.username
            or not admin_auth_service.verify_user_password(user, payload.password)
        ):
            logger.warning("管理员登录失败：username=%s", payload.username.strip()[:64])
            raise UnauthorizedError(INVALID_CREDENTIALS_MESSAGE)
        admin_auth_service.mark_login(db, user)
        token, claims = admin_auth_service.issue_token_for_user(settings, user)
        logger.info("管理员登录成功：username=%s", user.username)
        return _login_response(user, token, claims, user.username)

    # 兼容旧部署：数据库尚未注册管理员时，允许使用环境变量口令登录。
    if not settings.auth_enabled:
        raise AuthUnavailableError("尚未初始化管理员，请先完成首次注册")
    if not verify_password(settings, payload.password):
        logger.warning("管理员登录失败（旧版环境口令）")
        raise UnauthorizedError(INVALID_CREDENTIALS_MESSAGE)
    token, claims = issue_token(settings)
    logger.info("管理员登录成功（旧版环境口令）")
    return _login_response(None, token, claims, "admin")


@router.get("/session", response_model=SessionResponse, summary="检查当前登录状态")
def read_session(claims: TokenClaims = Depends(require_admin)) -> SessionResponse:
    return SessionResponse(
        authenticated=True,
        expires_at=claims.expires_at,
        username=claims.username or "admin",
        user_id=claims.user_id,
    )


@router.get("/profile", response_model=AdminProfileRead, summary="读取管理员资料")
def read_profile(
    claims: TokenClaims = Depends(require_admin), db: Session = Depends(get_db)
) -> AdminProfileRead:
    user = db.get(AdminUser, claims.user_id or admin_auth_service.ADMIN_ID)
    if user is None:
        raise NotFoundError("管理员账户不存在")
    return _profile_read(user)


@router.put(
    "/profile",
    response_model=AdminProfileUpdateResult,
    summary="修改管理员用户名或密码",
)
def update_profile(
    payload: AdminProfileUpdate,
    claims: TokenClaims = Depends(require_admin),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AdminProfileUpdateResult:
    user = db.get(AdminUser, claims.user_id or admin_auth_service.ADMIN_ID)
    if user is None:
        raise NotFoundError("管理员账户不存在")
    updated = admin_auth_service.update_credentials(
        db,
        user,
        current_password=payload.current_password,
        new_username=payload.new_username,
        new_password=payload.new_password,
    )
    token, token_claims = admin_auth_service.issue_token_for_user(settings, updated)
    logger.info("管理员凭据已更新：username=%s", updated.username)
    return AdminProfileUpdateResult(
        profile=_profile_read(updated),
        token=token,
        expires_at=token_claims.expires_at,
        message="用户名和密码已更新，旧登录令牌已失效",
    )
