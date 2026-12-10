"""VPS 管理接口模型。

设计约定：

* 所有读取模型都不包含密码/私钥，只有 ``*_configured`` 布尔标记；
* 写入模型允许一次性提交凭据，提交后只能覆盖、不能读回；
* Inbound 的 ``settings`` / ``stream_settings`` / ``sniffing`` 用字典表达，
  由适配器负责与 3x-ui 的 JSON 字符串互转。
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

_HOST_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")
_BASE_PATH_RE = re.compile(r"^/(?:[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*)?$")

InboundProtocol = Literal["vless", "vmess", "trojan", "shadowsocks"]
PanelKind = Literal["3x-ui", "s-ui"]
ProxyType = Literal["socks5", "http"]


def _clean_host(value: str) -> str:
    host = value.strip()
    if not host or not _HOST_RE.match(host):
        raise ValueError("主机地址只能包含字母、数字、点、冒号、下划线和连字符")
    return host


def _clean_domain(value: str) -> str:
    domain = value.strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(domain):
        raise ValueError("域名格式不正确，例如 panel.example.com")
    return domain


class VpsServerCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    host: str = Field(min_length=1, max_length=255)
    node_host: str | None = Field(default=None, max_length=255)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    ssh_user: str = Field(default="root", min_length=1, max_length=64)
    auth_method: Literal["password", "key"] = "password"
    password: str | None = Field(default=None, max_length=512)
    private_key: str | None = Field(default=None, max_length=16384)
    proxy_enabled: bool = False
    proxy_type: ProxyType = "socks5"
    proxy_host: str | None = Field(default=None, max_length=255)
    proxy_port: int | None = Field(default=None, ge=1, le=65535)
    proxy_username: str | None = Field(default=None, max_length=255)
    proxy_password: str | None = Field(default=None, max_length=512)
    remark: str | None = Field(default=None, max_length=500)

    @field_validator("name")
    @classmethod
    def _strip_name(cls, value: str) -> str:
        name = value.strip()
        if not name:
            raise ValueError("名称不能为空")
        return name

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        return _clean_host(value)

    @field_validator("node_host")
    @classmethod
    def _validate_node_host(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return _clean_host(value)

    @field_validator("proxy_host")
    @classmethod
    def _validate_proxy_host(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return _clean_host(value)

    @field_validator("proxy_username")
    @classmethod
    def _validate_proxy_username(cls, value: str | None) -> str | None:
        username = (value or "").strip()
        return username or None

    @field_validator("ssh_user")
    @classmethod
    def _validate_user(cls, value: str) -> str:
        user = value.strip()
        if not re.match(r"^[A-Za-z0-9._-]+$", user):
            raise ValueError("SSH 用户名只能包含字母、数字、点、下划线和连字符")
        return user

    @model_validator(mode="after")
    def _check_credentials(self) -> "VpsServerCreate":
        if self.auth_method == "password" and not (self.password or "").strip():
            raise ValueError("密码认证需要填写 SSH 密码")
        if self.auth_method == "key" and not (self.private_key or "").strip():
            raise ValueError("密钥认证需要粘贴私钥内容")
        if self.proxy_enabled:
            if not self.proxy_host:
                raise ValueError("启用 SSH 代理后需要填写代理地址")
            if self.proxy_port is None:
                raise ValueError("启用 SSH 代理后需要填写代理端口")
            if self.proxy_password and not self.proxy_username:
                raise ValueError("填写代理密码时需要同时填写代理用户名")
        return self


class VpsServerUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    host: str | None = Field(default=None, min_length=1, max_length=255)
    node_host: str | None = Field(default=None, max_length=255)
    ssh_port: int | None = Field(default=None, ge=1, le=65535)
    ssh_user: str | None = Field(default=None, min_length=1, max_length=64)
    auth_method: Literal["password", "key"] | None = None
    password: str | None = Field(default=None, max_length=512)
    private_key: str | None = Field(default=None, max_length=16384)
    proxy_enabled: bool | None = None
    proxy_type: ProxyType | None = None
    proxy_host: str | None = Field(default=None, max_length=255)
    proxy_port: int | None = Field(default=None, ge=1, le=65535)
    proxy_username: str | None = Field(default=None, max_length=255)
    proxy_password: str | None = Field(default=None, max_length=512)
    remark: str | None = Field(default=None, max_length=500)
    # 主机指纹变化后，管理员确认新指纹时置为 true
    confirm_host_key: bool = False

    @field_validator("name")
    @classmethod
    def _strip_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        name = value.strip()
        if not name:
            raise ValueError("名称不能为空")
        return name

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str | None) -> str | None:
        return None if value is None else _clean_host(value)

    @field_validator("node_host")
    @classmethod
    def _validate_node_host(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return _clean_host(value)

    @field_validator("proxy_host")
    @classmethod
    def _validate_proxy_host(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return _clean_host(value)

    @field_validator("proxy_username")
    @classmethod
    def _validate_proxy_username(cls, value: str | None) -> str | None:
        username = (value or "").strip()
        return username or None

    @field_validator("ssh_user")
    @classmethod
    def _validate_user(cls, value: str | None) -> str | None:
        if value is None:
            return None
        user = value.strip()
        if not re.match(r"^[A-Za-z0-9._-]+$", user):
            raise ValueError("SSH 用户名只能包含字母、数字、点、下划线和连字符")
        return user


class VpsServerRead(BaseModel):
    id: int
    name: str
    host: str
    node_host: str | None = None
    ssh_port: int
    ssh_user: str
    auth_method: str
    password_configured: bool
    private_key_configured: bool
    proxy_enabled: bool = False
    proxy_type: str = "socks5"
    proxy_host: str | None = None
    proxy_port: int | None = None
    proxy_username: str | None = None
    proxy_password_configured: bool = False
    host_key_fingerprint: str | None
    host_key_algorithm: str | None
    status: str
    last_checked_at: datetime | None
    last_latency_ms: int | None
    last_error: str | None
    remark: str | None
    panel_count: int = 0
    created_at: datetime | None = None
    updated_at: datetime | None = None


class VpsMetrics(BaseModel):
    hostname: str | None = None
    os: str | None = None
    kernel: str | None = None
    arch: str | None = None
    cpu_cores: int | None = None
    load1: float | None = None
    memory_total_mb: int | None = None
    memory_used_mb: int | None = None
    disk_total_mb: int | None = None
    disk_used_mb: int | None = None
    uptime_seconds: int | None = None


class VpsCheckRead(BaseModel):
    status: str
    latency_ms: int | None
    host_key_fingerprint: str | None
    host_key_algorithm: str | None
    host_key_changed: bool = False
    metrics: VpsMetrics | None = None
    error: str | None = None


class VpsCommandRequest(BaseModel):
    """在已保存的 SSH 连接上执行一条命令。

    ``command`` 允许粘贴多行脚本；不会做命令白名单限制，安全边界是管理员认证。
    """

    command: str = Field(min_length=1, max_length=16384)
    cwd: str | None = Field(default=None, max_length=4096)
    timeout_seconds: int = Field(default=120, ge=1, le=3600)
    use_pty: bool = False
    login_shell: bool = True

    @field_validator("command")
    @classmethod
    def _validate_command(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("命令不能为空")
        if "\x00" in value:
            raise ValueError("命令不能包含 NUL 字符")
        return value

    @field_validator("cwd")
    @classmethod
    def _validate_cwd(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        cwd = value.strip()
        if not cwd.startswith("/"):
            raise ValueError("工作目录必须是绝对路径")
        if any(ord(char) < 32 for char in cwd):
            raise ValueError("工作目录不能包含控制字符")
        return cwd


class VpsCommandRead(BaseModel):
    operation_id: int
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    truncated: bool = False


class VpsUploadRead(BaseModel):
    operation_id: int
    remote_path: str
    size: int
    sha256: str
    mode: str
    backup_path: str | None = None
    duration_ms: int


class VpsFileEntry(BaseModel):
    name: str
    path: str
    kind: Literal["directory", "file", "symlink", "other"]
    size: int = 0
    mode: str | None = None
    modified_at: datetime | None = None
    is_symlink: bool = False


class VpsFileListRead(BaseModel):
    path: str
    parent: str | None = None
    home: str | None = None
    entries: list[VpsFileEntry]
    truncated: bool = False


class PreflightCheck(BaseModel):
    key: str
    label: str
    ok: bool
    detail: str | None = None
    fatal: bool = True


class PreflightRead(BaseModel):
    ready: bool
    platform: str | None = None
    checks: list[PreflightCheck]
    error: str | None = None


class InstallRequest(BaseModel):
    panel_kind: PanelKind = "3x-ui"
    domain: str | None = Field(default=None, max_length=255)
    email: str | None = Field(default=None, max_length=255)
    panel_port: int = Field(default=2053, ge=1, le=65535)
    panel_username: str = Field(default="admin", min_length=3, max_length=64)
    panel_password: str = Field(min_length=12, max_length=128)
    issue_certificate: bool = True
    # 面板监听方式：有域名用 public；无域名用 tunnel（仅 127.0.0.1）
    access_mode: Literal["public", "tunnel"] = "public"

    @model_validator(mode="before")
    @classmethod
    def _apply_panel_defaults(cls, data: Any) -> Any:
        if not isinstance(data, dict) or data.get("panel_kind") != "s-ui":
            return data
        values = dict(data)
        values.setdefault("panel_port", 2095)
        values.setdefault("issue_certificate", False)
        values.setdefault("access_mode", "tunnel")
        return values

    @field_validator("domain")
    @classmethod
    def _validate_domain(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return _clean_domain(value)

    @field_validator("email")
    @classmethod
    def _validate_email(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        email = value.strip()
        if "@" not in email or len(email) > 255:
            raise ValueError("邮箱格式不正确")
        return email

    @field_validator("panel_username")
    @classmethod
    def _validate_panel_user(cls, value: str) -> str:
        if not re.match(r"^[A-Za-z0-9._-]{3,64}$", value):
            raise ValueError("面板用户名只能包含字母、数字、点、下划线和连字符")
        return value

    @field_validator("panel_password")
    @classmethod
    def _validate_panel_password(cls, value: str) -> str:
        if any(ch.isspace() for ch in value):
            raise ValueError("面板密码不能包含空白字符")
        if not value.strip():
            raise ValueError("面板密码不能为空")
        return value

    @model_validator(mode="after")
    def _check_domain_requirement(self) -> "InstallRequest":
        if self.panel_kind == "s-ui":
            if self.issue_certificate:
                raise ValueError("S-UI 当前不支持由 ProxyHub 自动申请证书；请使用隧道或 HTTP 公网访问")
            if self.panel_port >= 65535:
                raise ValueError("S-UI 面板端口需小于 65535（订阅端口默认为面板端口 + 1）")
            return self
        if self.access_mode == "public" and not self.domain:
            raise ValueError("公网访问必须填写域名；没有域名请选择隧道模式")
        if self.access_mode == "public" and not self.issue_certificate:
            raise ValueError("公网访问必须申请证书；否则面板仍会以 HTTP 暴露")
        if self.issue_certificate and not self.domain:
            raise ValueError("申请证书必须填写域名")
        return self


class PanelAdoptRequest(BaseModel):
    """接管一台已存在的 3x-ui 或 S-UI 面板（不重装，只登记并验证登录）。"""

    kind: PanelKind = "3x-ui"
    port: int = Field(ge=1, le=65535)
    web_base_path: str = Field(default="/", max_length=128)
    scheme: Literal["https", "http"] = "http"
    domain: str | None = Field(default=None, max_length=255)
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)
    access_mode: Literal["public", "tunnel"] = "tunnel"

    @model_validator(mode="before")
    @classmethod
    def _apply_panel_defaults(cls, data: Any) -> Any:
        if not isinstance(data, dict) or data.get("kind") != "s-ui":
            return data
        values = dict(data)
        values.setdefault("port", 2095)
        values.setdefault("web_base_path", "/app")
        values.setdefault("scheme", "http")
        values.setdefault("access_mode", "tunnel")
        return values

    @field_validator("web_base_path")
    @classmethod
    def _normalize_base_path(cls, value: str) -> str:
        path = value.strip() or "/"
        if not path.startswith("/"):
            path = "/" + path
        if len(path) > 1:
            path = path.rstrip("/")
        if not _BASE_PATH_RE.match(path):
            raise ValueError("Web Base Path 只能包含字母、数字、点、下划线、连字符和斜杠")
        return path

    @field_validator("username")
    @classmethod
    def _validate_username(cls, value: str) -> str:
        username = value.strip()
        if not re.match(r"^[A-Za-z0-9._-]{1,64}$", username):
            raise ValueError("面板用户名只能包含字母、数字、点、下划线和连字符")
        return username

    @field_validator("domain")
    @classmethod
    def _validate_domain(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return _clean_domain(value)


class VpsPanelRead(BaseModel):
    id: int
    server_id: int
    kind: str
    version: str | None
    scheme: str
    port: int
    web_base_path: str
    access_mode: str
    domain: str | None
    username: str
    password_configured: bool
    status: str
    last_login_at: datetime | None
    last_login_ok: bool | None
    last_error: str | None
    created_at: datetime | None = None
    updated_at: datetime | None = None


class VpsPanelUpdate(BaseModel):
    """修改面板的访问入口；不包含密码，密码只能通过重新接管更新。"""

    scheme: Literal["https", "http"] | None = None
    domain: str | None = Field(default=None, max_length=255)
    access_mode: Literal["public", "tunnel"] | None = None

    @field_validator("domain")
    @classmethod
    def _validate_domain(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return _clean_domain(value)


class PanelLoginRead(BaseModel):
    ok: bool
    version: str | None = None
    detail: str | None = None


class InboundRead(BaseModel):
    id: int
    remark: str
    protocol: str
    port: int
    listen: str
    enabled: bool
    total: int = 0
    up: int = 0
    down: int = 0
    client_count: int = 0
    expiry_time: int = 0
    tag: str | None = None
    settings: dict[str, Any] = Field(default_factory=dict)
    stream_settings: dict[str, Any] = Field(default_factory=dict)
    sniffing: dict[str, Any] = Field(default_factory=dict)


class InboundCreate(BaseModel):
    protocol: InboundProtocol
    port: int = Field(ge=1, le=65535)
    remark: str = Field(min_length=1, max_length=128)
    listen: str = Field(default="", max_length=255)
    settings: dict[str, Any] = Field(default_factory=dict)
    stream_settings: dict[str, Any] = Field(default_factory=dict)
    sniffing: dict[str, Any] = Field(default_factory=dict)
    enable: bool = True

    @field_validator("remark")
    @classmethod
    def _strip_remark(cls, value: str) -> str:
        remark = value.strip()
        if not remark:
            raise ValueError("备注不能为空")
        return remark


class InboundUpdate(BaseModel):
    protocol: InboundProtocol | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    remark: str | None = Field(default=None, min_length=1, max_length=128)
    listen: str | None = Field(default=None, max_length=255)
    settings: dict[str, Any] | None = None
    stream_settings: dict[str, Any] | None = None
    sniffing: dict[str, Any] | None = None
    enable: bool | None = None


class InboundDeleteRequest(BaseModel):
    """删除必须二次确认：输入节点备注原文。"""

    confirm_remark: str = Field(min_length=1, max_length=128)


class InboundImportRead(BaseModel):
    """入站客户端导入节点管理的结果。"""

    inbound_id: int
    total: int
    added: int
    updated: int = 0
    duplicate: int
    missing: int = 0
    failed: int
    errors: list[str] = Field(default_factory=list)


class PanelNodeSyncRead(BaseModel):
    """整台面板的节点同步结果。"""

    panel_id: int
    inbounds: int
    total: int
    added: int
    updated: int
    duplicate: int
    missing: int
    failed: int
    errors: list[str] = Field(default_factory=list)


class PanelNodeCleanupRead(BaseModel):
    """清理面板失联节点的结果。"""

    panel_id: int
    deleted: int


class InboundGenerateRequest(BaseModel):
    """一键生成节点请求。

    ``preset=auto`` 会先使用本地关键词规则；无法覆盖时才调用 DeepSeek。
    """

    preset: str = Field(default="auto", min_length=1, max_length=32)
    prompt: str | None = Field(default=None, max_length=1200)
    remark: str | None = Field(default=None, max_length=120)
    port: int | None = Field(default=None, ge=1, le=65535)
    sni: str | None = Field(default=None, max_length=253)
    import_to_nodes: bool = True

    @field_validator("preset", "remark", "sni")
    @classmethod
    def _strip_optional_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        result = value.strip()
        return result or None

    @field_validator("prompt")
    @classmethod
    def _strip_prompt(cls, value: str | None) -> str | None:
        if value is None:
            return None
        result = value.strip()
        return result or None


class NodeGeneratorPresetRead(BaseModel):
    id: str
    label: str
    protocol: str
    transport: str
    security: str
    description: str
    available: bool
    reason: str | None = None


class NodeGeneratorOptionsRead(BaseModel):
    presets: list[NodeGeneratorPresetRead]
    ai_configured: bool
    ai_model: str


class GeneratedInboundRead(BaseModel):
    inbound_id: int
    preset: str
    protocol: str
    port: int
    remark: str
    source: Literal["local", "deepseek"]
    share_links: list[str] = Field(default_factory=list)
    import_result: InboundImportRead | None = None
    notes: list[str] = Field(default_factory=list)


class VpsCertificateRead(BaseModel):
    id: int
    server_id: int
    panel_id: int | None
    domain: str
    purpose: str
    mode: str
    provider: str
    cert_path: str
    key_path: str
    issuer: str | None
    not_before: datetime | None
    not_after: datetime | None
    fingerprint: str | None
    status: str
    auto_renew: bool
    last_renewed_at: datetime | None
    last_checked_at: datetime | None
    last_error: str | None
    days_remaining: int | None = None


class VpsOperationRead(BaseModel):
    id: int
    server_id: int | None
    panel_id: int | None
    action: str
    status: str
    params: dict[str, Any] = Field(default_factory=dict)
    steps: list[Any] = Field(default_factory=list)
    result: dict[str, Any] = Field(default_factory=dict)
    error: str | None
    started_at: datetime | None
    finished_at: datetime | None
    duration_ms: int | None
    created_at: datetime | None = None


class OperationAccepted(BaseModel):
    operation_id: int
    status: str


class VpsSummary(BaseModel):
    servers_total: int = 0
    servers_online: int = 0
    panels_total: int = 0
    certificates_total: int = 0
    certificates_expiring: int = 0
