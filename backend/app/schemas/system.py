"""系统设置与诊断接口的数据模型（仅管理员可见）。"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator


class DnsResolverStatus(BaseModel):
    """订阅抓取使用的域名解析方式。"""

    enabled: bool = Field(description="是否启用 DoH 解析")
    mode: Literal["doh", "system"] = Field(description="当前实际使用的解析方式")
    url: str | None = Field(default=None, description="DoH 服务地址（未启用时为 null）")
    fallback_system_dns: bool = Field(description="DoH 失败时是否回退到系统 DNS")
    timeout: float = Field(description="单次 DoH 请求超时（秒）")
    max_bytes: int = Field(description="DoH 响应大小上限（字节）")
    source: Literal["runtime", "environment"] = Field(
        default="environment", description="当前设置来源"
    )
    updated_at: str | None = Field(default=None, description="运行期设置更新时间")
    note: str | None = Field(default=None, description="说明文字")


class DnsSettingsUpdate(BaseModel):
    """保存 DoH 运行期设置。"""

    enabled: bool
    url: str = Field(min_length=1, max_length=512)
    fallback_system_dns: bool = True

    @field_validator("url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        from app.services.doh_resolver import parse_doh_url

        normalized = value.strip()
        parse_doh_url(normalized)
        return normalized


class DnsLookupRequest(BaseModel):
    """手动解析一个域名的请求。"""

    host: str = Field(min_length=1, max_length=253, description="要解析的域名")

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        normalized = value.strip().rstrip(".").lower()
        if not normalized:
            raise ValueError("请输入要解析的域名")
        if any(character.isspace() for character in normalized):
            raise ValueError("域名中不能包含空白字符")
        if any(token in normalized for token in ("/", "@", "?")):
            raise ValueError("请只填写域名，不要粘贴完整地址")
        return normalized


class DnsLookupResult(BaseModel):
    """手动解析结果。"""

    host: str
    mode: Literal["doh", "system"]
    ips: list[str] = Field(default_factory=list)
    all_public: bool = Field(description="解析出的地址是否全部为公网地址")
    detail: str | None = Field(default=None, description="失败原因或提示（不含敏感值）")


class DeepSeekSettingsRead(BaseModel):
    """DeepSeek 配置状态；API Key 只返回是否已配置，永不回显明文。"""

    api_key_configured: bool
    api_key_source: Literal["runtime", "environment", "none"]
    source: Literal["runtime", "environment"]
    base_url: str
    model: str
    timeout: float
    verified_at: datetime | None = None
    last_error: str | None = None
    updated_at: datetime | None = None
    note: str | None = None


class DeepSeekSettingsUpdate(BaseModel):
    """保存 DeepSeek 配置；留空 API Key 表示保留现有 Key。"""

    api_key: str | None = Field(default=None, max_length=4096)
    clear_api_key: bool = False
    base_url: str = Field(min_length=1, max_length=512)
    model: str = Field(min_length=1, max_length=128)
    timeout: float = Field(ge=1, le=120)

    @field_validator("api_key")
    @classmethod
    def _strip_api_key(cls, value: str | None) -> str | None:
        if value is None:
            return None
        result = value.strip()
        return result or None

    @field_validator("base_url", "model")
    @classmethod
    def _strip_text(cls, value: str) -> str:
        return value.strip()

    @model_validator(mode="after")
    def _reject_key_and_clear(self) -> "DeepSeekSettingsUpdate":
        if self.api_key and self.clear_api_key:
            raise ValueError("不能同时填写新 API Key 和清除现有 Key")
        return self


class DeepSeekVerifyRead(BaseModel):
    settings: DeepSeekSettingsRead
    message: str


class DeepSeekDeleteRead(BaseModel):
    deleted: bool
    message: str
