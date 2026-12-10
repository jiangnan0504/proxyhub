"""系统设置与诊断接口。

全部接口都注册在管理分组下（``require_admin``），不对外公开：
DoH 服务地址、解析结果都属于部署细节，不应当暴露给未认证访问者。
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.redaction import redact_text
from app.db.session import get_db
from app.schemas.system import (
    DeepSeekDeleteRead,
    DeepSeekSettingsRead,
    DeepSeekSettingsUpdate,
    DeepSeekVerifyRead,
    DnsLookupRequest,
    DnsLookupResult,
    DnsResolverStatus,
    DnsSettingsUpdate,
)
from app.services.doh_resolver import build_resolver
from app.services import deepseek_service, runtime_settings
from app.services.url_safety import is_public_ip, normalize_ip

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/system", tags=["系统"])

DOH_NOTE = (
    "启用后，订阅抓取先用 HTTPS 查询 DNS，再把解析出的每个 IP 交给同一套公网校验；"
    "DoH 失败时按配置回退到系统 DNS。该功能只解决 DNS 被 fake-IP 等机制污染的问题，"
    "不会放宽 SSRF 策略：内网、环回与 198.18.0.0/15 等地址仍然会被拒绝。"
)

DEEPSEEK_NOTE = (
    "所有 DeepSeek 请求都由后端统一发出；API Key 加密保存在项目数据库，"
    "接口不会回显明文。数据库配置优先于环境变量，删除数据库配置后回退到 "
    "PROXYHUB_DEEPSEEK_* 环境变量。"
)


def _deepseek_settings_read(db: Session) -> DeepSeekSettingsRead:
    config = deepseek_service.get_config(db, get_settings())
    return DeepSeekSettingsRead(
        api_key_configured=config.configured,
        api_key_source=config.api_key_source,
        source=config.source,
        base_url=config.base_url,
        model=config.model,
        timeout=config.timeout,
        verified_at=config.verified_at,
        last_error=config.last_error,
        updated_at=config.updated_at,
        note=DEEPSEEK_NOTE,
    )


def _dns_status(db: Session) -> DnsResolverStatus:
    settings = get_settings()
    enabled = bool(settings.doh_enabled)
    row = runtime_settings.get_row(db)
    return DnsResolverStatus(
        enabled=enabled,
        mode="doh" if enabled else "system",
        url=settings.doh_url,
        fallback_system_dns=bool(settings.doh_fallback_system_dns),
        timeout=float(settings.doh_timeout),
        max_bytes=int(settings.doh_max_bytes),
        source="runtime" if row is not None else "environment",
        updated_at=row.updated_at.isoformat() if row is not None else None,
        note=DOH_NOTE,
    )


@router.get("/dns", response_model=DnsResolverStatus, summary="查看订阅域名解析方式")
def read_dns_status(db: Session = Depends(get_db)) -> DnsResolverStatus:
    return _dns_status(db)


@router.put("/dns", response_model=DnsResolverStatus, summary="保存 DoH 运行期设置")
def update_dns_settings(
    payload: DnsSettingsUpdate,
    db: Session = Depends(get_db),
) -> DnsResolverStatus:
    settings = get_settings()
    runtime_settings.save_doh_settings(
        db,
        settings,
        enabled=payload.enabled,
        url=payload.url,
        fallback_system_dns=payload.fallback_system_dns,
    )
    logger.info(
        "DoH 设置已更新：enabled=%s fallback=%s",
        payload.enabled,
        payload.fallback_system_dns,
    )
    return _dns_status(db)


@router.post("/dns/lookup", response_model=DnsLookupResult, summary="用当前解析方式解析一个域名")
def lookup_dns(payload: DnsLookupRequest) -> DnsLookupResult:
    """解析一个域名并逐个判断是否公网地址，用于确认 DNS 是否被劫持。"""
    settings = get_settings()
    mode = "doh" if settings.doh_enabled else "system"

    try:
        normalize_ip(payload.host)
    except ValueError:
        pass
    else:
        raise HTTPException(status_code=400, detail="请输入域名，而不是 IP 地址")

    resolver = build_resolver(settings)
    try:
        ips = resolver(payload.host, 443)
    except OSError as exc:
        # 解析器异常不包含目标地址；仍然统一脱敏并截断后再返回
        detail = f"{type(exc).__name__}: {redact_text(str(exc))}"[:200]
        logger.info("域名解析自检失败：%s", detail)
        return DnsLookupResult(host=payload.host, mode=mode, ips=[], all_public=False, detail=detail)
    except Exception as exc:  # noqa: BLE001 - 自检接口需要把异常转成可读结果
        logger.warning("域名解析自检异常: %s", redact_text(str(exc)))
        return DnsLookupResult(
            host=payload.host,
            mode=mode,
            ips=[],
            all_public=False,
            detail=f"解析失败：{type(exc).__name__}",
        )

    normalized = sorted({str(normalize_ip(ip)) for ip in ips})
    all_public = bool(normalized) and all(is_public_ip(ip) for ip in normalized)
    detail = None
    if not normalized:
        detail = "没有解析到任何地址"
    elif not all_public:
        detail = "解析到非公网地址：订阅抓取会被 SSRF 防护拒绝"
    return DnsLookupResult(
        host=payload.host,
        mode=mode,
        ips=normalized,
        all_public=all_public,
        detail=detail,
    )


@router.get(
    "/deepseek",
    response_model=DeepSeekSettingsRead,
    summary="读取 DeepSeek 配置状态",
)
def read_deepseek_settings(db: Session = Depends(get_db)) -> DeepSeekSettingsRead:
    return _deepseek_settings_read(db)


@router.put(
    "/deepseek",
    response_model=DeepSeekSettingsRead,
    summary="保存 DeepSeek 配置",
)
def update_deepseek_settings(
    payload: DeepSeekSettingsUpdate,
    db: Session = Depends(get_db),
) -> DeepSeekSettingsRead:
    deepseek_service.save_config(
        db,
        get_settings(),
        api_key=payload.api_key,
        clear_api_key=payload.clear_api_key,
        base_url=payload.base_url,
        model=payload.model,
        timeout=payload.timeout,
    )
    logger.info("DeepSeek 系统设置已更新")
    return _deepseek_settings_read(db)


@router.post(
    "/deepseek/verify",
    response_model=DeepSeekVerifyRead,
    summary="测试 DeepSeek API Key",
)
def verify_deepseek_settings(db: Session = Depends(get_db)) -> DeepSeekVerifyRead:
    config = deepseek_service.get_config(db, get_settings())
    message = deepseek_service.verify_config(db, config)
    return DeepSeekVerifyRead(settings=_deepseek_settings_read(db), message=message)


@router.delete(
    "/deepseek",
    response_model=DeepSeekDeleteRead,
    summary="删除数据库中的 DeepSeek 配置",
)
def delete_deepseek_settings(db: Session = Depends(get_db)) -> DeepSeekDeleteRead:
    deleted = deepseek_service.delete_config(db)
    return DeepSeekDeleteRead(
        deleted=deleted,
        message=(
            "DeepSeek 数据库配置已删除，当前回退到环境变量"
            if deleted
            else "数据库中没有 DeepSeek 配置，当前使用环境变量"
        ),
    )
