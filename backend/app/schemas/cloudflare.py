"""Cloudflare A 记录管理接口模型。

接口设计刻意保持"Token 只进不出"：写入模型接收明文 Token，读取模型只有
``token_configured`` 与时间戳，不包含任何凭据字段。
"""

from __future__ import annotations

import ipaddress
from datetime import datetime

from pydantic import BaseModel, Field, field_validator, model_validator


def _normalize_ipv4(value: str) -> str:
    try:
        return str(ipaddress.IPv4Address(value.strip()))
    except ipaddress.AddressValueError as exc:
        raise ValueError("必须是合法的 IPv4 地址") from exc


class CloudflareConnectionUpsert(BaseModel):
    """保存或轮换 API Token。"""

    api_token: str = Field(min_length=20, max_length=2048, description="Cloudflare API Token")
    zone_name: str | None = Field(
        default=None,
        min_length=1,
        max_length=255,
        description="Cloudflare Zone 名称，例如 example.com",
    )

    @field_validator("api_token")
    @classmethod
    def _strip_token(cls, value: str) -> str:
        token = value.strip()
        if len(token) < 20:
            raise ValueError("API Token 长度不足")
        return token

    @field_validator("zone_name")
    @classmethod
    def _normalize_zone_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        zone = value.strip().lower().rstrip(".")
        if not zone or "." not in zone:
            raise ValueError("Zone 名称格式不正确，例如 example.com")
        return zone


class CloudflareConnectionRead(BaseModel):
    zone_name: str
    zone_id: str | None
    token_configured: bool
    verified_at: datetime | None
    last_error: str | None
    created_at: datetime | None = None
    updated_at: datetime | None = None


class CloudflareVerifyResult(BaseModel):
    connection: CloudflareConnectionRead
    message: str


class CloudflareConnectionDeleteResult(BaseModel):
    deleted: bool
    message: str


class CloudflareRecordRead(BaseModel):
    id: str
    name: str
    type: str = "A"
    content: str
    proxied: bool = False
    ttl: int = 1
    comment: str | None = None
    created_on: str | None = None
    modified_on: str | None = None


class CloudflareRecordCreate(BaseModel):
    """新增单条 A 记录。名称可以是完整域名，也可以用 ``@`` 表示 Zone 根域。"""

    name: str = Field(min_length=1, max_length=255)
    content: str
    ttl: int | None = None
    proxied: bool = False
    comment: str | None = Field(default=None, max_length=100)

    @field_validator("name")
    @classmethod
    def _normalize_name(cls, value: str) -> str:
        name = (value or "").strip().lower().rstrip(".")
        if not name:
            raise ValueError("记录名称不能为空")
        return name

    @field_validator("content")
    @classmethod
    def _validate_content(cls, value: str) -> str:
        return _normalize_ipv4(value)

    @field_validator("ttl")
    @classmethod
    def _validate_ttl(cls, value: int | None) -> int | None:
        if value is None:
            return None
        if value != 1 and not 60 <= int(value) <= 86400:
            raise ValueError("TTL 只能为 1（Auto）或 60 ~ 86400 秒")
        return int(value)

    @model_validator(mode="after")
    def _validate_cloudflare_rules(self) -> "CloudflareRecordCreate":
        if self.proxied and self.ttl is not None and self.ttl != 1:
            raise ValueError("开启橙云代理时 TTL 必须为 1（Auto）")
        return self


class CloudflareRecordChanges(BaseModel):
    """批量修改时希望写入的新值；未出现的字段表示保持原值。"""

    content: str | None = None
    ttl: int | None = None
    proxied: bool | None = None
    comment: str | None = Field(default=None, max_length=100)

    @field_validator("content")
    @classmethod
    def _validate_content(cls, value: str | None) -> str | None:
        return None if value is None else _normalize_ipv4(value)

    @field_validator("ttl")
    @classmethod
    def _validate_ttl(cls, value: int | None) -> int | None:
        if value is None:
            return None
        if value != 1 and not 60 <= int(value) <= 86400:
            raise ValueError("TTL 只能为 1（Auto）或 60 ~ 86400 秒")
        return int(value)

    @model_validator(mode="after")
    def _require_one_field(self) -> "CloudflareRecordChanges":
        if not self.model_fields_set:
            raise ValueError("至少需要设置一个字段")
        if "content" in self.model_fields_set and self.content is None:
            raise ValueError("content 不能为 null")
        if "ttl" in self.model_fields_set and self.ttl is None:
            raise ValueError("ttl 不能为 null")
        if "proxied" in self.model_fields_set and self.proxied is None:
            raise ValueError("proxied 不能为 null")
        return self


class CloudflareBatchRequest(BaseModel):
    record_ids: list[str] = Field(min_length=1, max_length=50)
    changes: CloudflareRecordChanges

    @field_validator("record_ids")
    @classmethod
    def _dedupe_ids(cls, value: list[str]) -> list[str]:
        cleaned = [str(item).strip() for item in value if str(item).strip()]
        if not cleaned:
            raise ValueError("至少选择一条 A 记录")
        if len(set(cleaned)) != len(cleaned):
            raise ValueError("记录 ID 不能重复")
        return cleaned


class CloudflarePreviewItem(BaseModel):
    id: str
    name: str
    changes: list[str]
    content_before: str
    content_after: str
    ttl_before: int
    ttl_after: int
    proxied_before: bool
    proxied_after: bool
    comment_before: str | None
    comment_after: str | None


class CloudflarePreviewRead(BaseModel):
    preview_token: str
    zone_name: str
    total_selected: int
    changed_count: int
    unchanged_count: int
    items: list[CloudflarePreviewItem]


class CloudflareApplyRequest(CloudflareBatchRequest):
    preview_token: str = Field(min_length=16, max_length=128)
    confirm: bool = False


class CloudflareApplyItem(BaseModel):
    id: str
    name: str
    status: str
    error: str | None = None


class CloudflareApplyRead(BaseModel):
    operation_id: int
    status: str
    message: str
    applied_count: int
    failed_count: int
    items: list[CloudflareApplyItem]


class CloudflareDeletePreviewRequest(BaseModel):
    record_id: str = Field(min_length=1, max_length=64)


class CloudflareDeletePreviewRead(BaseModel):
    preview_token: str
    zone_name: str
    record: CloudflareRecordRead


class CloudflareDeleteRequest(CloudflareDeletePreviewRequest):
    preview_token: str = Field(min_length=16, max_length=128)
    confirm: bool = False


class CloudflareDeleteRead(BaseModel):
    operation_id: int
    status: str
    message: str
    record_id: str
    record_name: str


class CloudflareOperationRead(BaseModel):
    id: int
    action: str
    status: str
    zone_name: str
    record_count: int
    success_count: int
    failed_count: int
    details: list[dict] = Field(default_factory=list)
    error: str | None
    created_at: datetime


class CloudflareOperationList(BaseModel):
    items: list[CloudflareOperationRead]
