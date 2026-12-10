"""数据库管理员账户的注册、校验与凭据更新。"""

from __future__ import annotations

import hashlib
import re

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import (
    MIN_PASSWORD_LENGTH,
    TokenClaims,
    hash_password,
    issue_token,
    verify_password,
    verify_password_hash,
)
from app.models.admin_user import AdminUser
from app.models.mixins import utcnow
from app.services.errors import ConflictError, ValidationError

ADMIN_ID = 1
_USERNAME_RE = re.compile(r"^[^\s\x00-\x1f\x7f]{3,64}$")


def get_admin(db: Session) -> AdminUser | None:
    return db.get(AdminUser, ADMIN_ID)


def normalize_username(value: str) -> str:
    username = (value or "").strip()
    if not _USERNAME_RE.fullmatch(username):
        raise ValidationError("用户名需为 3 ~ 64 个字符，且不能包含空白或控制字符")
    return username


def _normalize_password(value: str) -> str:
    password = value or ""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(f"密码至少需要 {MIN_PASSWORD_LENGTH} 个字符")
    if len(password) > 128:
        raise ValidationError("密码不能超过 128 个字符")
    return password


def create_admin(
    db: Session,
    *,
    username: str,
    password: str,
    bootstrap_password: str | None,
    settings: Settings,
) -> AdminUser:
    """首次注册唯一管理员；已有账户时永久拒绝。"""
    if get_admin(db) is not None:
        raise ConflictError("管理员已注册，首次注册入口已关闭")

    # 旧部署已配置环境变量口令时，注册必须提供该口令，避免公网被抢占。
    if settings.auth_enabled and not verify_password(settings, bootstrap_password):
        raise ValidationError("部署口令不正确，无法完成首次注册")

    user = AdminUser(
        id=ADMIN_ID,
        username=normalize_username(username),
        password_hash=hash_password(_normalize_password(password)),
        credential_version=1,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError("管理员已注册，首次注册入口已关闭") from exc
    db.refresh(user)
    return user


def signing_secret(settings: Settings, user: AdminUser) -> str:
    """令牌签名材料：用户名、密码哈希与凭据版本任一变化都会使旧令牌失效。"""
    material = "::".join(
        [
            "proxyhub-admin",
            str(user.id),
            user.username,
            user.password_hash,
            str(user.credential_version),
            (settings.secret_key or "").strip(),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def issue_token_for_user(
    settings: Settings, user: AdminUser
) -> tuple[str, TokenClaims]:
    return issue_token(
        settings,
        signing_secret=signing_secret(settings, user),
        user_id=user.id,
        username=user.username,
        credential_version=user.credential_version,
    )


def verify_user_password(user: AdminUser, password: str | None) -> bool:
    return verify_password_hash(password or "", user.password_hash)


def mark_login(db: Session, user: AdminUser) -> None:
    user.last_login_at = utcnow()
    db.commit()
    db.refresh(user)


def update_credentials(
    db: Session,
    user: AdminUser,
    *,
    current_password: str,
    new_username: str | None,
    new_password: str | None,
) -> AdminUser:
    if not verify_user_password(user, current_password):
        raise ValidationError("当前密码不正确")

    username = user.username
    if new_username is not None and new_username.strip():
        username = normalize_username(new_username)

    password_hash = user.password_hash
    if new_password:
        password_hash = hash_password(_normalize_password(new_password))

    if username == user.username and password_hash == user.password_hash:
        raise ValidationError("用户名和新密码均未变化")

    user.username = username
    user.password_hash = password_hash
    user.credential_version += 1
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError("用户名已被占用") from exc
    db.refresh(user)
    return user
