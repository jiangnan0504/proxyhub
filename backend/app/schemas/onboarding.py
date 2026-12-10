"""首次部署向导的数据模型。"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator


StepState = Literal["complete", "current", "pending", "failed"]


class OnboardingStepRead(BaseModel):
    id: int
    key: str
    title: str
    description: str
    state: StepState
    detail: str | None = None


class OnboardingBootstrapRead(BaseModel):
    registration_required: bool
    registration_requires_bootstrap_password: bool = False
    completed: bool = False
    https_enabled: bool = False
    https_url: str | None = None
    access_url: str


class OnboardingStatusRead(BaseModel):
    completed: bool
    next_step: int
    zone_name: str | None = None
    hub_domain: str | None = None
    public_ip: str | None = None
    access_url: str
    https_url: str | None = None
    steps: list[OnboardingStepRead]
    server_id: int | None = None
    panel_id: int | None = None
    certificate_id: int | None = None
    node_id: int | None = None
    install_operation_id: int | None = None
    certificate_operation_id: int | None = None
    subscription_url: str | None = None
    clash_url: str | None = None


class OnboardingDomainsRequest(BaseModel):
    zone_name: str = Field(min_length=3, max_length=253)
    hub_prefix: str = Field(default="hub", min_length=1, max_length=40)

    @field_validator("zone_name", "hub_prefix")
    @classmethod
    def _strip(cls, value: str) -> str:
        return value.strip().lower().rstrip(".")


class OnboardingDomainsRead(BaseModel):
    zone_name: str
    hub_domain: str
    status: OnboardingStatusRead


class OnboardingCloudflareRequest(BaseModel):
    api_token: str = Field(min_length=20, max_length=2048)

    @field_validator("api_token")
    @classmethod
    def _strip_token(cls, value: str) -> str:
        return value.strip()


class OnboardingCloudflareRead(BaseModel):
    zone_name: str
    records: list[str]
    status: OnboardingStatusRead


class OnboardingLocalServerRequest(BaseModel):
    username: str = Field(default="root", min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=512)
    port: int = Field(default=22, ge=1, le=65535)
    host: str | None = Field(default=None, max_length=255)

    @field_validator("username")
    @classmethod
    def _strip_username(cls, value: str) -> str:
        username = value.strip()
        if not username:
            raise ValueError("SSH 用户名不能为空")
        return username


class OnboardingServerRead(BaseModel):
    server_id: int
    status: str
    detail: str
    onboarding: OnboardingStatusRead


class OnboardingOperationRead(BaseModel):
    operation_id: int
    action: str
    status: str
    error: str | None = None
    result: dict = Field(default_factory=dict)
    steps: list[dict] = Field(default_factory=list)
    onboarding: OnboardingStatusRead


class OnboardingNodeRead(BaseModel):
    inbound_id: int
    protocol: str
    port: int
    share_links: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    onboarding: OnboardingStatusRead


class OnboardingFinishRead(BaseModel):
    node_count: int
    https_url: str
    subscription_url: str
    clash_url: str
    onboarding: OnboardingStatusRead
