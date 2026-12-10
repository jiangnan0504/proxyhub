"""备份与恢复接口（第四阶段 C）。

全部注册在管理分组下，因此沿用既有的管理员认证依赖；未认证一律 401/503，
不存在公开的备份下载或恢复接口。

敏感数据：
* 下载返回的是归档本体，其中可能包含明文节点凭据（生成的 mihomo.yaml），
  因此只允许管理员下载，并在响应头显式标记敏感性，同时禁止缓存。
* 恢复接口要求显式 confirm，并且只有在解包校验、完整性检查、加密字段解密校验、
  还原前备份与恢复后校验全部通过后才会报告成功。
"""

from __future__ import annotations

import logging
from dataclasses import asdict

from fastapi import APIRouter, Depends, Query, Response
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.schemas.backup import (
    BackupCreateResult,
    BackupDeleteResult,
    BackupInfoRead,
    BackupListRead,
    BackupOperationListRead,
    BackupOperationRead,
    BackupPruneResult,
    BackupVerificationRead,
    RestoreRequest,
    RestoreResultRead,
)
from app.services import backup_service
from app.services.errors import ValidationError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/backups", tags=["备份与恢复"])

SENSITIVE_HEADER = "X-ProxyHub-Sensitive"


def _info_read(info: backup_service.BackupInfo) -> BackupInfoRead:
    return BackupInfoRead(**asdict(info), sensitivity=info.sensitivity)


def _verification_payload(result: backup_service.BackupVerification) -> dict:
    """dataclass → 响应模型参数；tuple 字段转成 list，避免重复传参。"""
    payload = asdict(result)
    payload["warnings"] = list(result.warnings)
    return payload


@router.get("", response_model=BackupListRead, summary="备份列表")
def read_backups(settings: Settings = Depends(get_settings)) -> BackupListRead:
    return BackupListRead(
        items=[_info_read(info) for info in backup_service.list_backups(settings)],
        backup_dir=str(settings.backup_dir),
        retention_count=settings.backup_retention_count,
        include_config=settings.backup_include_config,
        pre_restore_backup=settings.backup_pre_restore_backup,
        sensitivity_note=backup_service.SENSITIVITY_NOTE,
    )


@router.post("", response_model=BackupCreateResult, summary="立即创建备份")
def create_backup(settings: Settings = Depends(get_settings)) -> BackupCreateResult:
    result = backup_service.create_backup(settings, trigger="manual", reason="管理界面手动创建")
    payload = asdict(result)
    payload["pruned"] = list(result.pruned)
    return BackupCreateResult(**payload, sensitivity=result.sensitivity)


@router.post("/prune", response_model=BackupPruneResult, summary="按保留策略清理旧备份")
def prune_backups(settings: Settings = Depends(get_settings)) -> BackupPruneResult:
    result = backup_service.prune_backups(settings)
    return BackupPruneResult(removed=list(result.removed), kept=list(result.kept), retention_count=result.retention_count)


@router.get("/operations", response_model=BackupOperationListRead, summary="备份与恢复审计记录")
def read_operations(
    limit: int = Query(backup_service.OPERATIONS_DEFAULT_LIMIT, ge=1, le=backup_service.OPERATIONS_MAX_LIMIT),
    settings: Settings = Depends(get_settings),
) -> BackupOperationListRead:
    """读取独立审计日志；该文件位于日志目录，不会因为恢复数据库而被覆盖。"""
    records = backup_service.read_operations(settings, limit=limit)
    return BackupOperationListRead(
        items=[BackupOperationRead.model_validate(record) for record in records],
        log_name=backup_service.OPERATIONS_LOG_NAME,
        limit=limit,
    )


@router.post("/{name}/verify", response_model=BackupVerificationRead, summary="校验备份")
def verify_backup(name: str, settings: Settings = Depends(get_settings)) -> BackupVerificationRead:
    result = backup_service.verify_backup(settings, name)
    return BackupVerificationRead(**_verification_payload(result))


@router.get("/{name}/download", summary="下载备份归档（敏感数据）")
def download_backup(name: str, settings: Settings = Depends(get_settings)) -> Response:
    path = backup_service.resolve_backup_path(settings, name)
    logger.info("管理员下载备份：%s", path.name)
    return FileResponse(
        path,
        media_type="application/gzip",
        filename=path.name,
        headers={
            "Cache-Control": "no-store",
            SENSITIVE_HEADER: "true",
            "X-ProxyHub-Sensitive-Note": "backup archive may contain plaintext node credentials",
        },
    )


@router.post("/{name}/restore", response_model=RestoreResultRead, summary="恢复备份（受保护的维护流程）")
def restore_backup(
    name: str,
    payload: RestoreRequest,
    settings: Settings = Depends(get_settings),
    db: Session = Depends(get_db),
) -> RestoreResultRead:
    """恢复数据库与配置目录。

    执行期间会进入维护模式：管理写接口返回 503，进程内调度器会被暂停，
    数据库连接会被释放；完成后自动恢复。失败时会回滚并返回错误，不会静默成功。
    """
    if not payload.confirm:
        raise ValidationError("恢复操作需要显式确认（confirm=true）")

    # 认证依赖已经查询过管理员账户，请求会话会占用 SQLite 连接；
    # 先释放它，后续 disposer() 才能关闭全部连接并安全替换数据库文件。
    db.close()
    result = backup_service.restore_backup(
        settings,
        name,
        trigger="manual",
        reason=(payload.reason or "").strip(),
        pre_restore=payload.pre_restore_backup,
    )
    payload_out = asdict(result)
    payload_out["warnings"] = list(result.warnings)
    return RestoreResultRead(**payload_out)


@router.delete("/{name}", response_model=BackupDeleteResult, summary="删除备份")
def delete_backup(name: str, settings: Settings = Depends(get_settings)) -> BackupDeleteResult:
    result = backup_service.delete_backup(settings, name)
    return BackupDeleteResult(name=result.name, removed_files=list(result.removed_files))
