"""FastAPI 公共依赖：管理接口认证。"""

from __future__ import annotations

from fastapi import Depends, Header
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.security import TokenClaims, decode_token, extract_bearer_token
from app.db.session import get_db
from app.services import admin_auth_service
from app.services.errors import AuthUnavailableError, UnauthorizedError

UNAUTHORIZED_MESSAGE = "需要登录后才能访问管理接口"
AUTH_UNAVAILABLE_MESSAGE = (
    "管理接口未配置管理员口令（PROXYHUB_ADMIN_PASSWORD），已拒绝所有管理请求"
)


def authenticate_token(
    db: Session, settings: Settings, token: str | None
) -> TokenClaims:
    """校验登录令牌；WebSocket 等无法使用 Header 依赖的场景复用这一实现。"""

    user = admin_auth_service.get_admin(db)
    if user is not None:
        claims = decode_token(
            settings,
            token,
            signing_secret=admin_auth_service.signing_secret(settings, user),
        )
        if (
            claims is None
            or claims.user_id != user.id
            or claims.username != user.username
            or claims.credential_version != user.credential_version
        ):
            raise UnauthorizedError(UNAUTHORIZED_MESSAGE)
        return claims

    # 尚未创建数据库管理员时，继续兼容环境变量单一管理员口令。
    if not settings.auth_enabled:
        raise AuthUnavailableError(AUTH_UNAVAILABLE_MESSAGE)

    claims = decode_token(settings, token)
    if claims is None:
        raise UnauthorizedError(UNAUTHORIZED_MESSAGE)
    return claims


def require_admin(
    authorization: str | None = Header(default=None, alias="Authorization"),
    settings: Settings = Depends(get_settings),
    db: Session = Depends(get_db),
) -> TokenClaims:
    """管理接口的强制认证依赖。

    规则：
    * 未配置 ``PROXYHUB_ADMIN_PASSWORD`` → 503，fail closed，不返回任何业务数据。
    * 缺少或无效的 Bearer 令牌 → 401（附 ``WWW-Authenticate``）。

    返回值是已验证的令牌声明，供需要展示登录有效期的接口使用。
    """
    return authenticate_token(db, settings, extract_bearer_token(authorization))
