"""证书管理接口模型。"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)


class CertificateRead(BaseModel):
    id: int
    server_id: int
    server_name: str | None = None
    server_host: str | None = None
    panel_id: int | None = None
    panel_domain: str | None = None
    panel_port: int | None = None
    domain: str
    purpose: str
    mode: str
    provider: str
    cert_path: str
    key_path: str
    issuer: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    fingerprint: str | None = None
    status: str
    auto_renew: bool
    last_renewed_at: datetime | None = None
    last_checked_at: datetime | None = None
    last_error: str | None = None
    days_remaining: int | None = None


class CertificateSummary(BaseModel):
    total: int = 0
    active: int = 0
    expiring: int = 0
    expired: int = 0
    failed: int = 0
    managed: int = 0
    external: int = 0


class CertificateIssueRequest(BaseModel):
    server_id: int = Field(gt=0)
    domain: str = Field(min_length=1, max_length=255)
    email: str | None = Field(default=None, max_length=255)
    staging: bool = False
    bind: bool = True

    @field_validator("domain")
    @classmethod
    def _validate_domain(cls, value: str) -> str:
        domain = value.strip().lower().rstrip(".")
        if not _DOMAIN_RE.match(domain):
            raise ValueError("域名格式不合法")
        return domain

    @field_validator("email")
    @classmethod
    def _validate_email(cls, value: str | None) -> str | None:
        if value is None:
            return None
        email = value.strip()
        if not email:
            return None
        if "@" not in email or len(email) > 255:
            raise ValueError("邮箱格式不合法")
        return email


class CertificateUpdate(BaseModel):
    auto_renew: bool


class CertificateCheckRead(BaseModel):
    certificate_id: int
    changed: bool
    needs_renewal: bool
    days_remaining: int | None = None
    not_after: datetime | None = None
    error: str | None = None


class CertificateBindingRead(BaseModel):
    panel: dict[str, Any] = Field(default_factory=dict)
    inbounds: list[dict[str, Any]] = Field(default_factory=list)
    nodes: list[dict[str, Any]] = Field(default_factory=list)
    camouflage_sites: list[dict[str, Any]] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class CertificateDetailRead(BaseModel):
    certificate: CertificateRead
    bindings: CertificateBindingRead | None = None
