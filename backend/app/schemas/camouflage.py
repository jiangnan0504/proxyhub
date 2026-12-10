"""Reality 混淆网页接口模型。"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

CamouflageSiteStatus = Literal["pending", "active", "failed"]


class CamouflageSiteLaunch(BaseModel):
    server_id: int = Field(gt=0)
    certificate_id: int = Field(gt=0)
    panel_id: int | None = Field(default=None, gt=0)
    reality_inbound_id: int | None = Field(default=None, gt=0)
    local_port: int = Field(default=8443, ge=1024, le=65535)
    site_title: str = Field(default="山间来信", min_length=1, max_length=120)
    site_description: str = Field(
        default="记录阅读、行走与日常观察。",
        min_length=1,
        max_length=500,
    )
    bind_reality: bool = True

    @field_validator("site_title", "site_description")
    @classmethod
    def _strip_page_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("网页标题和简介不能为空")
        return text

    @model_validator(mode="after")
    def _require_reality_identity(self) -> "CamouflageSiteLaunch":
        if self.bind_reality and (
            self.panel_id is None or self.reality_inbound_id is None
        ):
            raise ValueError("绑定 Reality 时必须选择 3x-ui 面板和 Reality 入站")
        return self


class CamouflageSiteUpdate(BaseModel):
    local_port: int | None = Field(default=None, ge=1024, le=65535)
    site_title: str | None = Field(default=None, min_length=1, max_length=120)
    site_description: str | None = Field(default=None, min_length=1, max_length=500)
    panel_id: int | None = Field(default=None, gt=0)
    reality_inbound_id: int | None = Field(default=None, gt=0)
    bind_reality: bool | None = None

    @field_validator("site_title", "site_description")
    @classmethod
    def _strip_optional_page_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip()
        if not text:
            raise ValueError("网页标题和简介不能为空")
        return text


class CamouflageSiteRead(BaseModel):
    id: int
    server_id: int
    server_name: str
    server_host: str
    certificate_id: int
    domain: str
    panel_id: int | None = None
    reality_inbound_id: int | None = None
    local_port: int
    root_dir: str
    config_path: str
    site_title: str
    site_description: str
    status: CamouflageSiteStatus
    reality_bound: bool
    certificate_status: str
    certificate_not_after: datetime | None = None
    certificate_auto_renew: bool
    certificate_fingerprint: str | None = None
    response_status: int | None = None
    response_sha256: str | None = None
    public_ip: str | None = None
    resolved_ips: list[str] = Field(default_factory=list)
    verification: dict[str, Any] = Field(default_factory=dict)
    last_verified_at: datetime | None = None
    last_error: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None


class CamouflageCheck(BaseModel):
    key: str
    label: str
    ok: bool
    detail: str | None = None
    fatal: bool = False


class CamouflageVerificationRead(BaseModel):
    site_id: int
    domain: str
    checked_at: datetime
    ok: bool
    checks: list[CamouflageCheck] = Field(default_factory=list)
    local_https_status: int | None = None
    public_https_status: int | None = None
    public_ip: str | None = None
    resolved_ips: list[str] = Field(default_factory=list)
    certificate_fingerprint: str | None = None
    served_fingerprint: str | None = None
    reality: dict[str, Any] = Field(default_factory=dict)
