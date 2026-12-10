"""认证相关的请求与响应模型。"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    """管理员登录。

    ``password`` 只用于本次校验，不会写入日志或响应。
    """

    username: str | None = Field(default=None, max_length=64, description="管理员用户名")
    password: str = Field(min_length=1, max_length=256, description="管理员密码")


class LoginResponse(BaseModel):
    """登录成功后签发的令牌。"""

    token: str = Field(description="Bearer 令牌；请放在 Authorization 头中")
    token_type: str = Field(default="bearer")
    expires_in: int = Field(description="有效期（秒）")
    expires_at: int = Field(description="失效时间（Unix 秒）")
    username: str | None = Field(default=None, description="当前登录用户名")


class SessionResponse(BaseModel):
    """当前令牌的登录状态。"""

    authenticated: bool = Field(default=True)
    expires_at: int = Field(description="失效时间（Unix 秒）")
    username: str | None = Field(default=None, description="当前登录用户名")
    user_id: int | None = Field(default=None, description="账户 ID")


class BootstrapStatus(BaseModel):
    """首次注册状态，公开接口只暴露是否还需要初始化。"""

    registration_required: bool
    legacy_login_available: bool
    registration_requires_bootstrap_password: bool


class AdminRegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)
    bootstrap_password: str | None = Field(default=None, max_length=256)


class AdminProfileRead(BaseModel):
    id: int
    username: str
    credential_version: int
    last_login_at: datetime | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None


class AdminProfileUpdate(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_username: str | None = Field(default=None, max_length=64)
    new_password: str | None = Field(default=None, max_length=128)


class AdminProfileUpdateResult(BaseModel):
    profile: AdminProfileRead
    token: str
    expires_at: int
    message: str
