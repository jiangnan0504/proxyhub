"""Mihomo 配置生成相关的请求与响应模型。"""

from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator, model_validator


DEFAULT_TEST_URL = "http://www.gstatic.com/generate_204"
DEFAULT_INTERVAL = 300
DEFAULT_TOLERANCE = 50
DEFAULT_MIXED_PORT = 7890

DEFAULT_DNS_CN_NAMESERVERS = [
    "https://dns.alidns.com/dns-query",
    "https://doh.pub/dns-query",
]
DEFAULT_DNS_FOREIGN_NAMESERVERS = [
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/dns-query",
]
DEFAULT_DNS_BOOTSTRAP_NAMESERVERS = ["223.5.5.5", "119.29.29.29"]

GROUP_SELECT = "🚀 节点选择"
GROUP_AUTO = "♻️ 自动选择"
GROUP_FALLBACK = "🐟 漏网之鱼"

RESERVED_GROUP_NAMES = frozenset({"DIRECT", "REJECT", "GLOBAL"})
SUPPORTED_GROUP_TYPES = frozenset({"select", "url-test", "fallback"})

NO_RESOLVE_DIRECT_RULE_TYPES = frozenset({"IP-CIDR", "IP-CIDR6", "GEOIP"})


def _dns_server_host(value: str) -> str | None:
    """提取 DNS 服务器的主机部分，忽略代理组后缀和端口。"""
    candidate = value.split("#", 1)[0].strip()
    if not candidate:
        return None
    if "://" in candidate:
        try:
            return urlsplit(candidate).hostname
        except ValueError:
            return None
    if candidate.startswith("["):
        closing = candidate.find("]")
        if closing > 0:
            return candidate[1:closing]
    if candidate.count(":") == 1:
        host, port = candidate.rsplit(":", 1)
        if port.isdigit():
            return host
    return candidate


def _is_ip_dns_server(value: str) -> bool:
    host = _dns_server_host(value)
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _is_plain_ip_dns_server(value: str) -> bool:
    candidate = value.split("#", 1)[0].strip()
    if "://" in candidate:
        return False
    return _is_ip_dns_server(candidate)


class NodeSelector(BaseModel):
    """代理组的节点筛选条件；所有非空条件同时生效。"""

    protocol: str | None = Field(default=None, max_length=24)
    subscription: str | None = Field(default=None, max_length=128)
    name_contains: str | None = Field(default=None, max_length=128)

    @field_validator("protocol", "subscription", "name_contains")
    @classmethod
    def _strip_optional(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip()
        return text or None

    def has_filter(self) -> bool:
        return any((self.protocol, self.subscription, self.name_contains))


class ProxyGroupSettings(BaseModel):
    """一个由用户配置的 Mihomo 代理组。"""

    name: str = Field(min_length=1, max_length=64)
    type: Literal["select", "url-test", "fallback"] = "select"
    candidates: Literal["all", "filtered", "none"] = "all"
    node_filter: NodeSelector = Field(default_factory=NodeSelector)
    include_groups: list[str] = Field(default_factory=list, max_length=20)
    include_direct: bool = False
    url: str = Field(default=DEFAULT_TEST_URL, max_length=2048)
    interval: int = Field(default=DEFAULT_INTERVAL, ge=30, le=86400)
    tolerance: int = Field(default=DEFAULT_TOLERANCE, ge=0, le=5000)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("代理组名称不能为空")
        if any(char in text for char in ",\r\n"):
            raise ValueError("代理组名称不能包含逗号或换行")
        if text.upper() in RESERVED_GROUP_NAMES:
            raise ValueError(f"代理组名称不能使用保留字 {text}")
        return text

    @field_validator("include_groups")
    @classmethod
    def _validate_group_refs(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            text = item.strip()
            if not text:
                raise ValueError("代理组引用不能为空")
            if text.upper() in RESERVED_GROUP_NAMES:
                raise ValueError("include_groups 只接受其他代理组，不包含 DIRECT/REJECT")
            if text not in cleaned:
                cleaned.append(text)
        return cleaned

    @field_validator("url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        text = value.strip()
        if not text.startswith(("http://", "https://")):
            raise ValueError("测速地址必须是 http:// 或 https:// URL")
        return text


class DirectRuleSettings(BaseModel):
    """一条自定义直连规则；生成时统一写入 ``DIRECT`` 目标。"""

    type: Literal[
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "IP-CIDR",
        "IP-CIDR6",
        "PROCESS-NAME",
        "GEOIP",
    ]
    value: str = Field(min_length=1, max_length=255)
    no_resolve: bool = False

    @field_validator("value")
    @classmethod
    def _clean_value(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("直连规则的内容不能为空")
        if any(char in text for char in ",\r\n"):
            raise ValueError("直连规则内容不能包含逗号或换行")
        return text

    @model_validator(mode="after")
    def _validate_rule(self) -> "DirectRuleSettings":
        if self.no_resolve and self.type not in NO_RESOLVE_DIRECT_RULE_TYPES:
            raise ValueError(f"{self.type} 规则不支持 no-resolve")

        if self.type in {"DOMAIN", "DOMAIN-SUFFIX"}:
            value = self.value.casefold().rstrip(".")
            if self.type == "DOMAIN-SUFFIX":
                value = value.lstrip(".")
            if (
                not value
                or value.startswith(".")
                or ".." in value
                or "://" in value
                or "*" in value
                or any(char in value for char in "/\\:@?#[]")
                or not any(char.isalnum() for char in value)
                or any(char.isspace() for char in value)
            ):
                raise ValueError(f"域名格式不合法：{self.value}")
            self.value = value
        elif self.type == "DOMAIN-KEYWORD":
            if (
                any(char.isspace() for char in self.value)
                or "://" in self.value
                or any(char in self.value for char in "/\\:@?#[]")
            ):
                raise ValueError("DOMAIN-KEYWORD 不能包含空白、URL 协议或规则分隔符")
            self.value = self.value.casefold()
        elif self.type in {"IP-CIDR", "IP-CIDR6"}:
            try:
                network = ipaddress.ip_network(self.value, strict=False)
            except ValueError as exc:
                raise ValueError(f"IP 网段格式不合法：{self.value}") from exc
            expected_version = 4 if self.type == "IP-CIDR" else 6
            if network.version != expected_version:
                raise ValueError(f"{self.type} 需要 IPv{expected_version} 网段")
            self.value = str(network)
        elif self.type == "GEOIP":
            value = self.value.upper()
            if len(value) > 16 or any(
                not (char.isascii() and (char.isalnum() or char in "_-"))
                for char in value
            ):
                raise ValueError(f"GEOIP 代码格式不合法：{self.value}")
            self.value = value
        return self

    def to_mihomo_rule(self) -> str:
        """渲染为 Mihomo 规则字符串。"""
        parts = [self.type, self.value, "DIRECT"]
        if self.no_resolve:
            parts.append("no-resolve")
        return ",".join(parts)


class ConfigProfile(BaseModel):
    """一份完整的 Mihomo 生成策略。"""

    mixed_port: int = Field(default=DEFAULT_MIXED_PORT, ge=1024, le=65535)
    allow_lan: bool = False
    auto_regenerate_on_refresh: bool = False
    mode: Literal["rule", "global", "direct"] = "rule"
    log_level: Literal["silent", "error", "warning", "info", "debug"] = "info"
    ipv6: bool = False
    dns_enable: bool = True
    enhanced_mode: Literal["fake-ip", "redir-host"] = "fake-ip"
    dns_nameservers: list[str] = Field(default_factory=list, max_length=20)
    dns_fallback: list[str] = Field(default_factory=list, max_length=20)
    dns_split_enabled: bool = False
    dns_cn_nameservers: list[str] = Field(
        default_factory=lambda: list(DEFAULT_DNS_CN_NAMESERVERS), max_length=20
    )
    dns_foreign_nameservers: list[str] = Field(
        default_factory=lambda: list(DEFAULT_DNS_FOREIGN_NAMESERVERS), max_length=20
    )
    dns_foreign_proxy_group: str = Field(default="", max_length=64)
    dns_default_nameservers: list[str] = Field(
        default_factory=lambda: list(DEFAULT_DNS_BOOTSTRAP_NAMESERVERS), max_length=20
    )
    dns_proxy_server_nameservers: list[str] = Field(
        default_factory=lambda: list(DEFAULT_DNS_BOOTSTRAP_NAMESERVERS), max_length=20
    )
    tun_enabled: bool = False
    tun_stack: Literal["system", "gvisor", "mixed"] = "mixed"
    groups: list[ProxyGroupSettings] = Field(min_length=1, max_length=20)
    direct_rules: list[DirectRuleSettings] = Field(default_factory=list, max_length=200)
    rules: list[str] = Field(min_length=1, max_length=500)

    @field_validator(
        "dns_nameservers",
        "dns_fallback",
        "dns_cn_nameservers",
        "dns_foreign_nameservers",
        "dns_default_nameservers",
        "dns_proxy_server_nameservers",
    )
    @classmethod
    def _clean_dns_list(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            text = item.strip()
            if not text:
                continue
            if len(text) > 255 or "\n" in text or "\r" in text:
                raise ValueError("DNS 地址格式不合法")
            if text not in cleaned:
                cleaned.append(text)
        return cleaned

    @field_validator("dns_foreign_proxy_group")
    @classmethod
    def _clean_foreign_proxy_group(cls, value: str) -> str:
        text = value.strip()
        if any(char in text for char in "#,\r\n"):
            raise ValueError("DNS 分流代理组名称不能包含 #、逗号或换行")
        return text

    @field_validator("rules")
    @classmethod
    def _clean_rules(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            text = item.strip()
            if not text:
                raise ValueError("规则不能为空")
            if len(text) > 500 or "\n" in text or "\r" in text:
                raise ValueError("每条规则必须是单行且不超过 500 个字符")
            cleaned.append(text)
        return cleaned

    @model_validator(mode="after")
    def _validate_structure(self) -> "ConfigProfile":
        if self.dns_enable and not self.dns_split_enabled and not self.dns_nameservers:
            raise ValueError("启用 DNS 时至少需要一个 nameserver")
        if self.dns_split_enabled:
            if not self.dns_enable:
                raise ValueError("启用 DNS 分流时必须同时启用 DNS 配置")
            if not self.dns_cn_nameservers:
                raise ValueError("启用 DNS 分流时至少需要一个国内 DNS")
            if not self.dns_foreign_nameservers:
                raise ValueError("启用 DNS 分流时至少需要一个国外 DNS")
            if not self.dns_default_nameservers:
                raise ValueError("启用 DNS 分流时 default-nameserver 不能为空")
            if not self.dns_proxy_server_nameservers:
                raise ValueError("启用 DNS 分流时 proxy-server-nameserver 不能为空")
            for value in self.dns_foreign_nameservers:
                if not _is_ip_dns_server(value):
                    raise ValueError(
                        f"国外 DNS 必须使用 IP 地址以避免解析泄漏：{value}"
                    )
            for value in self.dns_default_nameservers:
                if not _is_plain_ip_dns_server(value):
                    raise ValueError(f"default-nameserver 必须使用 IP 地址：{value}")
            for value in self.dns_proxy_server_nameservers:
                if not _is_plain_ip_dns_server(value):
                    raise ValueError(f"proxy-server-nameserver 必须使用 IP 地址：{value}")

        names: list[str] = []
        groups_by_name: dict[str, ProxyGroupSettings] = {}
        for group in self.groups:
            if group.name in names:
                raise ValueError(f"代理组名称重复：{group.name}")
            names.append(group.name)
            groups_by_name[group.name] = group
            if group.type not in SUPPORTED_GROUP_TYPES:
                raise ValueError(f"不支持的代理组类型：{group.type}")
            if group.candidates == "filtered" and not group.node_filter.has_filter():
                raise ValueError(f"代理组 {group.name} 选择 filtered 时至少需要一个筛选条件")
            if group.candidates == "none" and not group.include_groups and not group.include_direct:
                raise ValueError(f"代理组 {group.name} 没有任何成员来源")
            if group.type == "url-test":
                if group.include_groups:
                    raise ValueError(f"url-test 代理组 {group.name} 不能引用其他代理组")
                if group.include_direct:
                    raise ValueError(f"url-test 代理组 {group.name} 不能包含 DIRECT")
                if group.candidates == "none":
                    raise ValueError(f"url-test 代理组 {group.name} 至少需要一类节点")

        name_set = set(names)
        graph: dict[str, list[str]] = {}
        for group in self.groups:
            for ref in group.include_groups:
                if ref not in name_set:
                    raise ValueError(f"代理组 {group.name} 引用了不存在的代理组：{ref}")
            graph[group.name] = list(group.include_groups)

        if self.dns_split_enabled:
            group_name = self.dns_foreign_proxy_group
            if not group_name:
                raise ValueError("启用 DNS 分流时必须选择一个国外 DNS 代理组")
            if group_name.upper() in RESERVED_GROUP_NAMES:
                raise ValueError("国外 DNS 代理组不能使用 DIRECT / REJECT / GLOBAL")
            if group_name not in name_set:
                raise ValueError(f"国外 DNS 代理组不存在：{group_name}")

            visited: set[str] = set()

            def contains_direct(name: str) -> bool:
                if name in visited:
                    return False
                visited.add(name)
                group = groups_by_name[name]
                if group.include_direct:
                    return True
                return any(contains_direct(ref) for ref in group.include_groups)

            if contains_direct(group_name):
                raise ValueError(
                    f"国外 DNS 代理组 {group_name} 不能直接或间接包含 DIRECT，否则仍会泄漏 DNS 查询"
                )

        state: dict[str, int] = {}

        def visit(name: str) -> None:
            status = state.get(name, 0)
            if status == 1:
                raise ValueError(f"代理组引用存在循环：{name}")
            if status == 2:
                return
            state[name] = 1
            for ref in graph[name]:
                visit(ref)
            state[name] = 2

        for name in graph:
            visit(name)

        unique_direct_rules: list[DirectRuleSettings] = []
        seen_direct_rules: set[str] = set()
        for rule in self.direct_rules:
            key = rule.to_mihomo_rule().casefold()
            if key in seen_direct_rules:
                continue
            seen_direct_rules.add(key)
            unique_direct_rules.append(rule)
        self.direct_rules = unique_direct_rules
        if len(self.direct_rules) + len(self.rules) > 500:
            raise ValueError("直连规则与普通规则合计不能超过 500 条")

        parts = [part.strip() for part in self.rules[-1].split(",")]
        if len(parts) < 2 or parts[0].upper() != "MATCH":
            raise ValueError("最后一条规则必须是 MATCH,<代理组>")
        target = parts[1]
        if target not in name_set and target.upper() not in {"DIRECT", "REJECT"}:
            raise ValueError(f"最后一条 MATCH 规则引用了不存在的代理组：{target}")

        return self


class ConfigProfilePreset(BaseModel):
    """内置生成模板；只包含策略，不包含任何节点凭据。"""

    key: str
    name: str
    description: str
    profile: ConfigProfile


class ConfigProfileOptions(BaseModel):
    """配置生成页面需要的当前策略与可选值。"""

    profile: ConfigProfile
    defaults: ConfigProfile
    presets: list[ConfigProfilePreset] = Field(default_factory=list)
    subscriptions: list[str] = Field(default_factory=list)
    protocols: list[str] = Field(default_factory=list)
    total_nodes: int = 0
    enabled_nodes: int = 0


class ConfigBuildRequest(BaseModel):
    """预览 / 生成时可以携带尚未保存的策略。"""

    profile: ConfigProfile | None = None


class ConfigPreview(BaseModel):
    """预览结果：只生成，不写盘。"""

    yaml_text: str = Field(description="生成的 YAML 文本")
    node_count: int = Field(description="写入配置的节点数量")
    checksum: str = Field(description="YAML 文本的 SHA-256")
    proxy_names: list[str] = Field(default_factory=list, description="配置中的代理名称")
    warnings: list[str] = Field(default_factory=list, description="被跳过的节点及原因")


class ConfigGenerated(BaseModel):
    """生成并保存后的结果。"""

    generated_at: datetime
    node_count: int
    checksum: str
    size_bytes: int
    yaml_text: str
    proxy_names: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    subscription_path: str = Field(description="带令牌的订阅输出路径（需自行拼接主机名）")


class ConfigCurrent(BaseModel):
    """当前已保存配置的元信息与内容。"""

    exists: bool = Field(description="是否已经生成过配置")
    generated_at: datetime | None = None
    node_count: int = 0
    size_bytes: int = 0
    checksum: str | None = None
    yaml_text: str | None = None
    subscription_path: str = Field(description="带令牌的订阅输出路径")


class ConfigValidation(BaseModel):
    """配置校验结果。"""

    valid: bool
    errors: list[str] = Field(default_factory=list)
    node_count: int = 0


ReviewStatus = Literal["pass", "warning", "fail"]


class ConfigReviewCheck(BaseModel):
    """一项兼容性审查结果。"""

    id: str
    label: str
    status: ReviewStatus
    detail: str


class ConfigReviewCompatibility(BaseModel):
    """两个目标客户端的兼容性结论。"""

    openclash: ReviewStatus
    clash_verge: ReviewStatus


class ConfigReviewResult(BaseModel):
    """当前配置的本地智能兼容性审查结果。"""

    passed: bool
    message: str
    engine: str = "local-rules-v1"
    compatibility: ConfigReviewCompatibility
    checks: list[ConfigReviewCheck] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    reviewed_at: datetime
    generated_at: datetime | None = None
    node_count: int = 0
    checksum: str | None = None


class ConfigOutputToken(BaseModel):
    """订阅输出令牌。"""

    token: str = Field(description="独立于管理员口令的输出令牌")
    subscription_path: str
