"""管理接口认证（单用户自托管场景）。

设计取舍：
* 只有一个管理员口令，不做多用户、角色与权限矩阵——本阶段的目标是
  "未认证不能读写管理数据"，而不是完整的账户体系。
* 登录成功后签发 HMAC-SHA256 签名的令牌，服务端**不保存会话**：
  进程重启不会丢失登录状态，但也没有可单独吊销的会话列表。
* 令牌签名密钥优先取 ``PROXYHUB_SECRET_KEY``；未配置时由管理员口令派生，
  管理员口令一旦变更，此前签发的令牌全部失效。
* 未配置管理员口令时，:func:`decode_token` 会抛出/返回失败，调用方必须拒绝请求
  （fail closed），绝不能退化成"无认证即放行"。
* 口令与令牌都不写入日志或错误响应：比较使用 :func:`hmac.compare_digest`，
  失败信息是固定文案，不回显输入内容。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass

from app.core.config import Settings

TOKEN_PREFIX = "ph1"
SEPARATOR = "."
MIN_PASSWORD_LENGTH = 8


class AuthNotConfiguredError(RuntimeError):
    """未配置管理员口令，管理接口不可用。"""


@dataclass(frozen=True)
class TokenClaims:
    """已校验的令牌声明。"""

    issued_at: int
    expires_at: int
    user_id: int | None = None
    username: str | None = None
    credential_version: int | None = None


def _signing_key(settings: Settings, signing_secret: str | None = None) -> bytes:
    """令牌签名密钥：显式密钥优先，否则由管理员口令派生。"""
    if signing_secret:
        return hashlib.sha256(f"proxyhub::user::{signing_secret}".encode("utf-8")).digest()

    explicit = (settings.secret_key or "").strip()
    if explicit:
        return hashlib.sha256(f"proxyhub::secret::{explicit}".encode("utf-8")).digest()

    password = (settings.admin_password or "").strip()
    if not password:
        raise AuthNotConfiguredError("未配置管理员口令")
    return hashlib.sha256(f"proxyhub::derived::{password}".encode("utf-8")).digest()


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def verify_password(settings: Settings, candidate: str | None) -> bool:
    """常量时间比较管理员口令；未配置口令时恒为 False。"""
    expected = (settings.admin_password or "").strip()
    if not expected:
        return False
    given = (candidate or "").strip()
    return hmac.compare_digest(expected.encode("utf-8"), given.encode("utf-8"))


def password_is_weak(settings: Settings) -> bool:
    """口令是否短于建议长度（仅用于启动日志提醒，不阻止运行）。"""
    value = (settings.admin_password or "").strip()
    return bool(value) and len(value) < MIN_PASSWORD_LENGTH


def issue_token(
    settings: Settings,
    *,
    now: int | None = None,
    signing_secret: str | None = None,
    user_id: int | None = None,
    username: str | None = None,
    credential_version: int | None = None,
) -> tuple[str, TokenClaims]:
    """签发登录令牌，返回 ``(token, claims)``。"""
    if not settings.auth_enabled and not signing_secret:
        raise AuthNotConfiguredError("未配置管理员口令")

    issued_at = int(time.time() if now is None else now)
    ttl = max(int(settings.auth_token_ttl), 60)
    expires_at = issued_at + ttl

    payload: dict[str, object] = {
        "iat": issued_at,
        "exp": expires_at,
        "nonce": secrets.token_hex(16),
    }
    if user_id is not None:
        payload["uid"] = user_id
    if username is not None:
        payload["usr"] = username
    if credential_version is not None:
        payload["cv"] = credential_version
    body = _b64encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signature = hmac.new(
        _signing_key(settings, signing_secret), body.encode("ascii"), hashlib.sha256
    ).digest()
    token = f"{TOKEN_PREFIX}{SEPARATOR}{body}{SEPARATOR}{_b64encode(signature)}"
    return token, TokenClaims(
        issued_at=issued_at,
        expires_at=expires_at,
        user_id=user_id,
        username=username,
        credential_version=credential_version,
    )


def decode_token(
    settings: Settings,
    token: str | None,
    *,
    now: int | None = None,
    signing_secret: str | None = None,
) -> TokenClaims | None:
    """校验令牌的签名与有效期；任何异常都返回 ``None``，不向外抛细节。"""
    if not token:
        return None

    parts = token.strip().split(SEPARATOR)
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
        return None

    body, signature = parts[1], parts[2]
    try:
        expected = hmac.new(
            _signing_key(settings, signing_secret), body.encode("ascii"), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(expected, _b64decode(signature)):
            return None
        payload = json.loads(_b64decode(body).decode("utf-8"))
    except (AuthNotConfiguredError, ValueError, TypeError, binascii.Error, UnicodeDecodeError):
        return None

    if not isinstance(payload, dict):
        return None
    try:
        issued_at = int(payload["iat"])
        expires_at = int(payload["exp"])
    except (KeyError, TypeError, ValueError):
        return None

    current = int(time.time() if now is None else now)
    if expires_at <= current:
        return None
    user_id = payload.get("uid")
    username = payload.get("usr")
    credential_version = payload.get("cv")
    return TokenClaims(
        issued_at=issued_at,
        expires_at=expires_at,
        user_id=int(user_id) if isinstance(user_id, int) else None,
        username=str(username) if isinstance(username, str) else None,
        credential_version=(
            int(credential_version) if isinstance(credential_version, int) else None
        ),
    )


SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32


def hash_password(password: str) -> str:
    """使用标准库 scrypt 生成带随机盐的口令哈希。"""
    raw = (password or "").encode("utf-8")
    if not raw:
        raise ValueError("密码不能为空")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        raw,
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return "scrypt${}${}${}${}${}".format(
        SCRYPT_N,
        SCRYPT_R,
        SCRYPT_P,
        _b64encode(salt),
        _b64encode(digest),
    )


def verify_password_hash(password: str, encoded: str | None) -> bool:
    """校验 scrypt 口令哈希；格式错误或空值均返回 False。"""
    if not password or not encoded:
        return False
    try:
        algorithm, n_text, r_text, p_text, salt_text, digest_text = encoded.split("$")
        if algorithm != "scrypt":
            return False
        expected = _b64decode(digest_text)
        digest = hashlib.scrypt(
            password.encode("utf-8"),
            salt=_b64decode(salt_text),
            n=int(n_text),
            r=int(r_text),
            p=int(p_text),
            dklen=len(expected),
        )
        return hmac.compare_digest(digest, expected)
    except (ValueError, TypeError, binascii.Error):
        return False


def extract_bearer_token(authorization: str | None) -> str | None:
    """从 ``Authorization: Bearer <token>`` 头中取出令牌。"""
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer":
        return None
    token = value.strip()
    return token or None
