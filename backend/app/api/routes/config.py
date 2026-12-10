"""Mihomo 配置生成接口。

分组：
* ``router``（需要管理员认证）：预览、生成、查看、下载、校验、令牌管理。
* ``public_router``（公开）：``GET /api/config/sub/{token}``，
  使用独立、不可猜测的令牌，供 Mihomo 以 ``proxy-providers`` 方式拉取。

失败保护：生成或校验不通过时不会写入任何文件，磁盘上始终保留上一份可用配置。
日志只记录节点数量、大小与校验和，不记录节点内容、UUID 或密码。
"""

from __future__ import annotations

import logging

import yaml
from fastapi import APIRouter, Depends, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.node import Node, ProxyProtocol
from app.models.subscription import Subscription
from app.schemas.config import (
    ConfigBuildRequest,
    ConfigCurrent,
    ConfigGenerated,
    ConfigOutputToken,
    ConfigPreview,
    ConfigProfile,
    ConfigProfileOptions,
    ConfigReviewResult,
    ConfigValidation,
)
from app.services import (
    config_generation_service,
    config_profile,
    config_review,
    config_store,
    mihomo_generator,
)
from app.services.errors import NotFoundError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/config", tags=["配置生成"])
public_router = APIRouter(prefix="/config", tags=["配置生成"])

SUBSCRIPTION_NOT_FOUND_MESSAGE = "订阅链接无效或尚未生成配置"


def _profile_for_request(db: Session, payload: ConfigBuildRequest | None) -> ConfigProfile:
    if payload is not None and payload.profile is not None:
        return payload.profile
    return config_profile.load_profile(db)


def _profile_options(db: Session) -> ConfigProfileOptions:
    """汇总策略编辑器需要的真实节点与订阅选项。"""
    profile = config_profile.load_profile(db)
    subscriptions = list(
        db.scalars(select(Subscription.name).distinct().order_by(Subscription.name))
    )
    total_nodes = db.scalar(select(func.count()).select_from(Node)) or 0
    enabled_nodes = (
        db.scalar(
            select(func.count()).select_from(Node).where(Node.enabled.is_(True))
        )
        or 0
    )
    return ConfigProfileOptions(
        profile=profile,
        defaults=config_profile.default_profile(),
        presets=config_profile.profile_presets(),
        subscriptions=[name for name in subscriptions if name],
        protocols=[protocol.value for protocol in ProxyProtocol],
        total_nodes=total_nodes,
        enabled_nodes=enabled_nodes,
    )


@router.get("/profile", response_model=ConfigProfileOptions, summary="查看生成策略与可选值")
def read_profile(db: Session = Depends(get_db)) -> ConfigProfileOptions:
    return _profile_options(db)


@router.put("/profile", response_model=ConfigProfileOptions, summary="保存生成策略")
def save_profile(
    profile: ConfigProfile,
    db: Session = Depends(get_db),
) -> ConfigProfileOptions:
    """保存后立即生效；不会修改节点、订阅或订阅输出令牌。"""
    config_profile.save_profile(db, profile)
    logger.info(
        "Mihomo 生成策略已保存：代理组=%s 直连规则=%s 规则=%s",
        len(profile.groups),
        len(profile.direct_rules),
        len(profile.rules),
    )
    return _profile_options(db)


@router.post("/profile/reset", response_model=ConfigProfileOptions, summary="恢复默认生成策略")
def reset_profile(db: Session = Depends(get_db)) -> ConfigProfileOptions:
    config_profile.reset_profile(db)
    logger.info("Mihomo 生成策略已恢复默认")
    return _profile_options(db)


@router.post("/preview", response_model=ConfigPreview, summary="预览生成的 Mihomo 配置")
def preview_config(
    payload: ConfigBuildRequest | None = None,
    db: Session = Depends(get_db),
) -> ConfigPreview:
    """只生成并校验，不写入磁盘。"""
    nodes, names_by_node = config_generation_service.load_nodes(db)
    result = mihomo_generator.generate_config(
        nodes,
        profile=_profile_for_request(db, payload),
        subscription_names_by_node=names_by_node,
    )
    return ConfigPreview(
        yaml_text=result.yaml_text,
        node_count=result.node_count,
        checksum=result.checksum,
        proxy_names=result.proxy_names,
        warnings=result.warnings,
    )


@router.post("/generate", response_model=ConfigGenerated, summary="生成并保存 Mihomo 配置")
def generate_config(
    payload: ConfigBuildRequest | None = None,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ConfigGenerated:
    """生成 → 校验 → 原子写盘；任何一步失败都不会覆盖上一份可用配置。"""
    saved = config_generation_service.generate_and_save(
        db,
        settings,
        profile=_profile_for_request(db, payload),
    )
    token = config_store.get_output_token(db, settings)

    logger.info(
        "已生成 Mihomo 配置：节点数=%s 大小=%s 校验和=%s",
        saved.node_count,
        saved.size_bytes,
        saved.checksum[:12],
    )
    return ConfigGenerated(
        generated_at=saved.generated_at,
        node_count=saved.node_count,
        checksum=saved.checksum,
        size_bytes=saved.size_bytes,
        yaml_text=saved.yaml_text,
        proxy_names=saved.proxy_names,
        warnings=saved.warnings,
        subscription_path=config_store.subscription_path(token),
    )


@router.get("/current", response_model=ConfigCurrent, summary="查看当前已保存的配置")
def read_current_config(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ConfigCurrent:
    stored = config_store.read_current(settings)
    token = config_store.get_output_token(db, settings)
    return ConfigCurrent(
        exists=stored.exists,
        generated_at=stored.generated_at,
        node_count=stored.node_count,
        size_bytes=stored.size_bytes,
        checksum=stored.checksum,
        yaml_text=stored.text,
        subscription_path=config_store.subscription_path(token),
    )


@router.get("/download", summary="下载当前配置", response_class=Response)
def download_config(settings: Settings = Depends(get_settings)) -> Response:
    stored = config_store.read_current(settings)
    if not stored.exists or stored.text is None:
        raise NotFoundError("尚未生成任何配置，请先生成")
    return Response(
        content=stored.text,
        media_type="application/x-yaml",
        headers={
            "Content-Disposition": 'attachment; filename="mihomo.yaml"',
            "X-Config-Checksum": stored.checksum or "",
            "Cache-Control": "no-store",
        },
    )


@router.post("/validate", response_model=ConfigValidation, summary="校验当前已保存的配置")
def validate_current_config(settings: Settings = Depends(get_settings)) -> ConfigValidation:
    stored = config_store.read_current(settings)
    if not stored.exists or stored.text is None:
        raise NotFoundError("尚未生成任何配置，无法校验")

    try:
        payload = yaml.safe_load(stored.text)
    except yaml.YAMLError:
        # 不回显解析器原文，避免把文件内容带进错误响应
        return ConfigValidation(valid=False, errors=["YAML 解析失败"], node_count=0)

    if not isinstance(payload, dict):
        return ConfigValidation(valid=False, errors=["配置根节点不是对象"], node_count=0)

    errors = mihomo_generator.validate_config(payload)
    return ConfigValidation(valid=not errors, errors=errors, node_count=stored.node_count)


@router.post("/review", response_model=ConfigReviewResult, summary="审查当前配置的客户端兼容性")
def review_current_config(settings: Settings = Depends(get_settings)) -> ConfigReviewResult:
    """本地智能审查 OpenClash / Clash Verge 兼容性，不上传配置内容。"""
    stored = config_store.read_current(settings)
    if not stored.exists or stored.text is None:
        raise NotFoundError("尚未生成任何配置，请先生成后再审查")

    result = config_review.review_yaml_text(
        stored.text,
        generated_at=stored.generated_at,
        node_count=stored.node_count,
        checksum=stored.checksum,
    )
    logger.info(
        "Mihomo 配置兼容性审查完成：通过=%s 节点数=%s 警告数=%s",
        result.passed,
        result.node_count,
        len(result.warnings),
    )
    return result


@router.get("/output-token", response_model=ConfigOutputToken, summary="查看订阅输出令牌")
def read_output_token(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ConfigOutputToken:
    token = config_store.get_output_token(db, settings)
    return ConfigOutputToken(token=token, subscription_path=config_store.subscription_path(token))


@router.post("/output-token/rotate", response_model=ConfigOutputToken, summary="重置订阅输出令牌")
def rotate_output_token(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ConfigOutputToken:
    """重置后，使用旧令牌的链接立即失效。"""
    token = config_store.rotate_output_token(db)
    logger.info("订阅输出令牌已重置")
    return ConfigOutputToken(token=token, subscription_path=config_store.subscription_path(token))


@public_router.get("/sub/{token}", summary="通过订阅令牌获取配置", response_class=Response)
def read_subscription_config(
    token: str,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    """公开接口：不使用管理员认证，改为校验独立令牌。

    令牌无效与配置不存在返回同一条消息，避免泄露令牌是否有效。
    """
    if not config_store.token_matches(db, token):
        raise NotFoundError(SUBSCRIPTION_NOT_FOUND_MESSAGE)

    stored = config_store.read_current(settings)
    if not stored.exists or stored.text is None:
        raise NotFoundError(SUBSCRIPTION_NOT_FOUND_MESSAGE)

    return Response(
        content=stored.text,
        media_type="text/yaml; charset=utf-8",
        headers={"Cache-Control": "no-store", "X-Config-Checksum": stored.checksum or ""},
    )
