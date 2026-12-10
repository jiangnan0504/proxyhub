"""当前 Mihomo 配置的本地智能兼容性审查。

审查完全在本机执行，不调用外部 AI，也不上传配置内容：生成的 YAML 里含有节点
UUID、密码等凭据，交给第三方模型会造成凭据泄露。这里使用确定性的结构检查，
覆盖 OpenClash 与 Clash Verge 共同依赖的 Mihomo 配置格式。

审查结果中的 ``pass`` 表示当前规则未发现阻断性问题；它不能替代客户端实际启动，
最终仍应以 OpenClash / Clash Verge 的启动日志为准。
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import yaml

from app.schemas.config import (
    ConfigReviewCheck,
    ConfigReviewCompatibility,
    ConfigReviewResult,
)
from app.services import mihomo_generator

ENGINE = "local-rules-v1"
PASS = "pass"
WARNING = "warning"
FAIL = "fail"

SUPPORTED_NETWORKS = frozenset({"tcp", "ws", "grpc", "h2", "http"})
SUPPORTED_MODES = frozenset({"rule", "global", "direct"})
SUPPORTED_LOG_LEVELS = frozenset({"silent", "error", "warning", "info", "debug"})
SUPPORTED_TUN_STACKS = frozenset({"system", "gvisor", "mixed"})
RESERVED_GROUP_NAMES = frozenset({"DIRECT", "REJECT", "GLOBAL"})
MAX_CONFIG_BYTES = 10 * 1024 * 1024
FAILED_MESSAGE = "审查未通过，配置可能无法被 OpenClash 或 Clash Verge 正常加载。"


def _check(
    check_id: str,
    label: str,
    *,
    errors: list[str] | None = None,
    warnings: list[str] | None = None,
    success: str,
) -> ConfigReviewCheck:
    errors = errors or []
    warnings = warnings or []
    if errors:
        status = FAIL
        detail = "；".join(errors[:6])
    elif warnings:
        status = WARNING
        detail = "；".join(warnings[:6])
    else:
        status = PASS
        detail = success
    return ConfigReviewCheck(id=check_id, label=label, status=status, detail=detail)


def _review_core(config: dict[str, Any]) -> ConfigReviewCheck:
    errors = mihomo_generator.validate_config(config, include_dns=False)
    return _check(
        "core",
        "Mihomo 节点、代理组与规则结构",
        errors=errors,
        success="节点字段、代理组引用与规则结构正常。",
    )


def _review_transports(config: dict[str, Any]) -> ConfigReviewCheck:
    errors: list[str] = []
    proxies = config.get("proxies")
    if isinstance(proxies, list):
        for index, proxy in enumerate(proxies, start=1):
            if not isinstance(proxy, dict):
                continue
            label = str(proxy.get("name") or f"第 {index} 个代理")
            network = str(proxy.get("network") or "tcp").strip().lower()
            if network not in SUPPORTED_NETWORKS:
                errors.append(f"{label} 使用了 Mihomo 不支持的传输方式：{network}")
            for option_key in ("ws-opts", "grpc-opts", "h2-opts", "http-opts", "reality-opts"):
                value = proxy.get(option_key)
                if value is not None and not isinstance(value, dict):
                    errors.append(f"{label} 的 {option_key} 必须是对象")
    return _check(
        "transport",
        "传输层参数",
        errors=errors,
        success="TCP / WebSocket / gRPC / h2 / HTTP 参数格式正常。",
    )


def _review_groups(config: dict[str, Any]) -> ConfigReviewCheck:
    errors: list[str] = []
    proxies = config.get("proxies")
    proxy_names = {
        str(item.get("name")).strip()
        for item in proxies
        if isinstance(item, dict) and item.get("name")
    } if isinstance(proxies, list) else set()

    groups = config.get("proxy-groups")
    if not isinstance(groups, list) or not groups:
        errors.append("配置中没有任何代理组")
    else:
        seen: set[str] = set()
        for group in groups:
            if not isinstance(group, dict):
                errors.append("代理组不是对象")
                continue
            name = str(group.get("name") or "").strip()
            if not name:
                errors.append("代理组缺少名称")
                continue
            if name in seen:
                errors.append(f"代理组名称重复：{name}")
            seen.add(name)
            if name.upper() in RESERVED_GROUP_NAMES:
                errors.append(f"代理组名称不能使用保留字：{name}")
            if name in proxy_names:
                errors.append(f"代理组与节点同名，客户端可能无法区分：{name}")

    return _check(
        "groups",
        "代理组名称与成员",
        errors=errors,
        success="代理组名称唯一，且与节点名称没有冲突。",
    )


def _review_client_options(config: dict[str, Any]) -> ConfigReviewCheck:
    errors: list[str] = []
    warnings: list[str] = []

    mixed_port = config.get("mixed-port")
    if mixed_port is None:
        warnings.append("未设置 mixed-port，客户端将使用自身默认端口")
    elif not isinstance(mixed_port, int) or isinstance(mixed_port, bool) or not 1 <= mixed_port <= 65535:
        errors.append("mixed-port 必须是 1-65535 的整数")

    mode = config.get("mode")
    if mode is None:
        warnings.append("未设置 mode，将使用客户端默认值")
    elif not isinstance(mode, str) or mode.lower() not in SUPPORTED_MODES:
        errors.append("mode 必须是 rule / global / direct")

    log_level = config.get("log-level")
    if log_level is None:
        warnings.append("未设置 log-level")
    elif not isinstance(log_level, str) or log_level.lower() not in SUPPORTED_LOG_LEVELS:
        errors.append("log-level 不是 Mihomo 支持的级别")

    for key in ("allow-lan", "ipv6"):
        value = config.get(key)
        if value is not None and not isinstance(value, bool):
            errors.append(f"{key} 必须是布尔值")

    if config.get("allow-lan") is True:
        warnings.append("allow-lan 已开启：客户端会在局域网监听代理端口，请确认网络环境可信")

    return _check(
        "options",
        "基础客户端参数",
        errors=errors,
        warnings=warnings,
        success="mixed-port、mode、log-level 与布尔开关类型正常。",
    )


def _review_dns(config: dict[str, Any]) -> ConfigReviewCheck:
    dns = config.get("dns")
    if dns is None:
        return _check("dns", "DNS 配置", success="未生成 dns 段，客户端将使用自身 DNS 设置。")
    if not isinstance(dns, dict):
        return _check("dns", "DNS 配置", errors=["dns 必须是对象"], success="")

    errors = mihomo_generator.validate_dns_config(config)
    has_split_policy = isinstance(dns.get("nameserver-policy"), dict)

    return _check(
        "dns",
        "DNS 配置",
        errors=errors,
        success=(
            "DNS 分流策略正常：国内域名走国内 DNS，国外域名通过代理组查询。"
            if has_split_policy
            else "DNS 开关、nameserver 与 fallback 格式正常。"
        ),
    )


def _review_tun(config: dict[str, Any]) -> ConfigReviewCheck:
    tun = config.get("tun")
    if tun is None:
        return _check("tun", "TUN 配置", success="未生成 tun 段。")
    if not isinstance(tun, dict):
        return _check("tun", "TUN 配置", errors=["tun 必须是对象"], success="")

    errors: list[str] = []
    enable = tun.get("enable")
    if enable is not None and not isinstance(enable, bool):
        errors.append("tun.enable 必须是布尔值")
    stack = tun.get("stack")
    if stack is not None and str(stack) not in SUPPORTED_TUN_STACKS:
        errors.append("tun.stack 必须是 system / gvisor / mixed")

    warnings: list[str] = []
    if enable is True:
        warnings.append(
            "TUN 已启用：Clash Verge 可直接使用；OpenClash 通常自行管理 TUN / 透明代理，请确认不会冲突"
        )

    return _check(
        "tun",
        "TUN 配置",
        errors=errors,
        warnings=warnings,
        success="TUN 未启用。",
    )


def review_config(
    config: dict[str, Any],
    *,
    generated_at: datetime | None,
    node_count: int,
    checksum: str | None,
) -> ConfigReviewResult:
    """审查一份已经解析的 Mihomo 配置。"""
    checks = [
        _review_core(config),
        _review_transports(config),
        _review_groups(config),
        _review_client_options(config),
        _review_dns(config),
        _review_tun(config),
    ]
    errors = [check.detail for check in checks if check.status == FAIL]
    warnings = [check.detail for check in checks if check.status == WARNING]
    passed = not errors

    tun = config.get("tun")
    tun_enabled = isinstance(tun, dict) and tun.get("enable") is True
    if not passed:
        compatibility = ConfigReviewCompatibility(openclash=FAIL, clash_verge=FAIL)
        message = FAILED_MESSAGE
    else:
        compatibility = ConfigReviewCompatibility(
            openclash=WARNING if tun_enabled else PASS,
            clash_verge=PASS,
        )
        message = "审查通过，可以正常使用。"

    return ConfigReviewResult(
        passed=passed,
        message=message,
        engine=ENGINE,
        compatibility=compatibility,
        checks=checks,
        warnings=warnings,
        reviewed_at=datetime.now(timezone.utc),
        generated_at=generated_at,
        node_count=node_count,
        checksum=checksum,
    )


def _failed_result(
    *,
    check_id: str,
    label: str,
    detail: str,
    generated_at: datetime | None,
    node_count: int,
    checksum: str | None,
) -> ConfigReviewResult:
    return ConfigReviewResult(
        passed=False,
        message=FAILED_MESSAGE,
        engine=ENGINE,
        compatibility=ConfigReviewCompatibility(openclash=FAIL, clash_verge=FAIL),
        checks=[ConfigReviewCheck(id=check_id, label=label, status=FAIL, detail=detail)],
        warnings=[],
        reviewed_at=datetime.now(timezone.utc),
        generated_at=generated_at,
        node_count=node_count,
        checksum=checksum,
    )


def review_yaml_text(
    text: str,
    *,
    generated_at: datetime | None,
    node_count: int,
    checksum: str | None,
) -> ConfigReviewResult:
    """解析并审查 YAML 文本；解析失败也返回结构化的未通过结果。"""
    if len(text.encode("utf-8")) > MAX_CONFIG_BYTES:
        return _failed_result(
            check_id="size",
            label="YAML 文件大小",
            detail="配置文件超过 10 MB，拒绝审查",
            generated_at=generated_at,
            node_count=node_count,
            checksum=checksum,
        )
    try:
        payload = yaml.safe_load(text)
    except yaml.YAMLError:
        return _failed_result(
            check_id="yaml",
            label="YAML 解析",
            detail="YAML 解析失败，文件可能已损坏",
            generated_at=generated_at,
            node_count=node_count,
            checksum=checksum,
        )
    if not isinstance(payload, dict):
        return _failed_result(
            check_id="root",
            label="YAML 根节点",
            detail="配置根节点必须是对象",
            generated_at=generated_at,
            node_count=node_count,
            checksum=checksum,
        )
    return review_config(
        payload,
        generated_at=generated_at,
        node_count=node_count,
        checksum=checksum,
    )
