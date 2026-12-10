"""本地备份与恢复（第四阶段 C）。

目标：在 Docker 部署下，可靠地备份与恢复 ProxyHub 的数据库与必要配置。

## 备份内容
* SQLite 一致性快照（sqlite3 在线备份 API，见 :mod:`app.db.sqlite_backup`）；
* 生成的 Mihomo 配置目录（``data/config/``），它可能包含**明文的节点凭据**，
  因此备份/下载都需要管理员认证，并在清单中显式标记为敏感数据。

**默认不备份**：`.env`、日志、加密密钥、任何明文凭据文件（配置目录除外，见上）。

## 归档格式
``backups/proxyhub-<UTC>-<随机>.tar.gz`` + 同名 `.manifest.json` 清单（归档内也有一份）。
清单逐条记录相对路径、大小、SHA-256、创建时间，并记录数据库迁移版本与备份格式版本。
写入采用"先写临时文件再原子替换"，失败不会留下半截文件。

## 保留策略
只删除**专用备份目录内、符合 ProxyHub 备份命名规则**的归档及其清单。
不接受任何来自客户端的路径，避免被利用成任意文件删除。

## 恢复：受保护的维护流程
数据库与配置目录不是一个天然的整体，两者一起换掉也不是原子操作。
因此恢复严格按下面的顺序执行，任何一步失败都会回滚，绝不静默宣称成功：

1. 取**跨进程维护锁**（备份与恢复互斥；残留锁需要超过阈值才会被接管）；
2. 在临时目录解包并完整校验（结构、成员路径、逐文件 SHA-256、格式版本、清单覆盖度）；
3. 校验快照的 SQLite 完整性、迁移版本，并**真实尝试解密**归档内的每一个加密字段；
4. 进入维护模式：暂停进程内的管理写接口、释放数据库连接（WAL/SHM 一并收尾）；
5. **创建还原前备份**（默认开启），保证回滚有据可依；
6. 把现有数据库与配置目录移到临时"回收站"，再安装归档内的文件；
7. 恢复后校验：SQLite 完整性、迁移版本对齐（必要时执行 alembic upgrade head）、
   应用连接可用性；失败则把旧文件搬回去；
8. 记录审计（见下）、释放维护模式与维护锁。

## 审计
恢复会替换数据库，因此审计记录**不能只写在数据库里**。
本模块把每一次备份/恢复/删除/清理都追加写入独立文件
``<log_dir>/backup-operations.jsonl``（脱敏、追加式）。
日志目录不在恢复范围内，所以恢复本身的记录在恢复之后依然存在。
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.engine import make_url

from app.core.config import BACKEND_DIR, Settings
from app.core.crypto import (
    CredentialCipherError,
    current_key_fingerprint,
    get_cipher,
)
from app.core.redaction import redact_text
from app.db import sqlite_backup
from app.db.alembic_utils import build_alembic_config, get_head_revision
from app.db.session import get_engine, reset_database_state
from app.models.mixins import utcnow
from app.services import backup_archive
from app.services.backup_archive import (
    ArchiveEntry,
    ArchiveLimits,
    ArchiveValidation,
    BackupArchiveError,
)
from app.services.errors import ConflictError, MaintenanceError, NotFoundError, ValidationError

logger = logging.getLogger(__name__)

OPERATIONS_LOG_NAME = "backup-operations.jsonl"
MAINTENANCE_LOCK_NAME = "proxyhub-maintenance.lock"
OPERATIONS_DEFAULT_LIMIT = 50
OPERATIONS_MAX_LIMIT = 200

SENSITIVITY_NOTE = (
    "该归档包含订阅地址密文，以及可能含明文节点凭据的生成配置，属于敏感数据，"
    "必须按管理员数据保管，不要上传到公开位置。"
)

CONFIG_ARTIFACT = "mihomo.yaml"


# --------------------------------------------------------------------------- #
# 维护模式闸门
# --------------------------------------------------------------------------- #

_maintenance_gate = threading.Event()


def maintenance_active() -> bool:
    """当前进程是否处于备份恢复的维护模式。"""
    return _maintenance_gate.is_set()


def require_not_maintenance() -> None:
    """FastAPI 依赖：维护模式下拒绝管理接口（尤其是会写数据库的接口）。"""
    if _maintenance_gate.is_set():
        raise MaintenanceError(
            "系统正在进行备份恢复维护，管理接口暂时不可用；请稍后重试"
        )


def reset_maintenance_state() -> None:
    """清除维护模式标记（仅供测试与故障恢复使用）。"""
    _maintenance_gate.clear()


@contextmanager
def maintenance_mode() -> Iterator[None]:
    """在进程内声明"正在做文件级维护"。"""
    _maintenance_gate.set()
    try:
        yield
    finally:
        _maintenance_gate.clear()


def _stale_lock(settings: Settings, lock_path: Path) -> bool:
    try:
        age = time.time() - lock_path.stat().st_mtime
    except OSError:
        return False
    return age > settings.backup_maintenance_lock_stale_seconds


@contextmanager
def maintenance_lock(settings: Settings, *, operation: str) -> Iterator[Path]:
    """跨进程维护锁：备份与恢复互斥。

    用 `O_CREAT|O_EXCL` 创建锁文件，因此不同进程也会互斥（不是"进程内锁假装"）。
    只有明显残留（超过 `backup_maintenance_lock_stale_seconds` 且无人持有）的锁
    才会被接管，避免一次崩溃永久堵死备份功能。
    """
    lock_path = settings.data_dir / MAINTENANCE_LOCK_NAME
    lock_path.parent.mkdir(parents=True, exist_ok=True)

    handle: int | None = None
    try:
        handle = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        if not _stale_lock(settings, lock_path):
            raise ConflictError("已有备份或恢复操作正在进行，请稍后重试") from None
        logger.warning("发现残留的维护锁，已接管：%s", MAINTENANCE_LOCK_NAME)
        lock_path.unlink(missing_ok=True)
        handle = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)

    try:
        os.write(
            handle,
            f"pid={os.getpid()} operation={operation} started_at={utcnow().isoformat()}".encode(
                "utf-8"
            ),
        )
        os.close(handle)
        handle = None
        yield lock_path
    finally:
        if handle is not None:  # pragma: no cover - 仅在写入失败时走到
            os.close(handle)
        lock_path.unlink(missing_ok=True)


# --------------------------------------------------------------------------- #
# 独立审计日志（不放在会被恢复覆盖的数据库里）
# --------------------------------------------------------------------------- #

def operations_log_path(settings: Settings) -> Path:
    return settings.log_dir / OPERATIONS_LOG_NAME


def redact_payload(value: Any) -> Any:
    """递归脱敏任意审计字段：字符串走统一的脱敏规则，容器逐项处理。

    恢复原因之类的自由文本可能被用户写成完整订阅地址，因此不能只脱敏 message / error。
    """
    if isinstance(value, str):
        # 本系统生成的备份文件名格式固定（且已通过白名单校验），其中没有凭据，
        # 但它恰好长到会被通用脱敏规则误判成"长令牌"，因此原样保留。
        if backup_archive.is_backup_archive_name(value):
            return value
        return redact_text(value)
    if isinstance(value, (list, tuple)):
        return [redact_payload(item) for item in value]
    if isinstance(value, dict):
        return {str(key): redact_payload(item) for key, item in value.items()}
    return value


def append_operation(
    settings: Settings,
    *,
    operation: str,
    status: str,
    trigger: str,
    backup_name: str | None = None,
    duration_ms: int | None = None,
    message: str | None = None,
    error: str | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """追加一条脱敏审计记录；返回写入的记录。"""
    record: dict[str, Any] = {
        "timestamp": utcnow().isoformat(),
        "operation": operation,
        "status": status,
        "trigger": trigger,
        "backup_name": backup_name,
        "duration_ms": duration_ms,
        "message": redact_text(message or "") or None,
        "error": redact_text(error or "") or None,
    }
    if details:
        record["details"] = redact_payload(details)

    path = operations_log_path(settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False)
    try:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(f"{line}\n")
    except OSError as exc:  # 审计写不进去时必须留下告警，但不改变业务结果
        logger.error("写入备份审计日志失败：%s", type(exc).__name__)
    return record


def read_operations(settings: Settings, limit: int = OPERATIONS_DEFAULT_LIMIT) -> list[dict[str, Any]]:
    """读取最近的审计记录（倒序）。日志文件缺失或某行损坏都不影响返回。"""
    bounded = max(1, min(int(limit), OPERATIONS_MAX_LIMIT))
    path = operations_log_path(settings)
    if not path.is_file():
        return []

    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []

    records: list[dict[str, Any]] = []
    for line in reversed(lines):
        text = line.strip()
        if not text:
            continue
        try:
            payload = json.loads(text)
        except ValueError:
            continue
        if isinstance(payload, dict):
            records.append(payload)
        if len(records) >= bounded:
            break
    return records


# --------------------------------------------------------------------------- #
# 路径与限制
# --------------------------------------------------------------------------- #

def sqlite_database_path(settings: Settings) -> Path | None:
    """从数据库地址解析出 SQLite 文件路径；非文件型数据库返回 None。"""
    try:
        url = make_url(settings.resolved_database_url)
    except Exception:  # noqa: BLE001 - 非法地址按"不支持文件级备份"处理
        return None
    if url.get_backend_name() != "sqlite":
        return None
    database = url.database
    if not database or database == ":memory:":
        return None
    path = Path(database)
    if not path.is_absolute():
        path = BACKEND_DIR / path
    return path


def archive_limits(settings: Settings) -> ArchiveLimits:
    return ArchiveLimits(
        max_entries=settings.backup_max_archive_entries,
        max_total_bytes=settings.backup_max_archive_total_bytes,
        max_file_bytes=settings.backup_max_archive_file_bytes,
    )


def resolve_backup_path(settings: Settings, name: str) -> Path:
    """把"备份文件名"解析为备份目录内的绝对路径。

    只接受符合 ProxyHub 命名规则的文件名，且必须落在备份目录内，
    因此不存在"用客户端传入的路径删除任意文件"的可能。
    """
    candidate = (name or "").strip()
    if not backup_archive.is_backup_archive_name(candidate):
        raise ValidationError("备份文件名不合法（只接受本系统生成的备份文件名）")

    root = settings.backup_dir.resolve()
    target = (root / candidate).resolve()
    if target.parent != root:
        raise ValidationError("备份文件名不合法（不得指向备份目录之外）")
    if not target.is_file():
        raise NotFoundError("备份文件不存在")
    return target


def _sqlite_sidecars(database: Path) -> list[Path]:
    return [
        database.with_name(f"{database.name}-wal"),
        database.with_name(f"{database.name}-shm"),
        database.with_name(f"{database.name}-journal"),
    ]


def _remove_sidecars(database: Path) -> None:
    for sidecar in _sqlite_sidecars(database):
        sidecar.unlink(missing_ok=True)


# --------------------------------------------------------------------------- #
# 备份列表与信息
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class BackupInfo:
    """备份目录中一份备份的元信息。"""

    name: str
    size_bytes: int
    created_at: datetime
    manifest_present: bool
    file_count: int
    total_bytes: int
    database_revision: str | None
    has_config: bool
    contains_plaintext_credentials: bool
    format_version: int
    key_fingerprint: str | None

    @property
    def sensitivity(self) -> str:
        return SENSITIVITY_NOTE


def _read_sidecar_manifest(settings: Settings, archive_name: str) -> dict[str, Any] | None:
    path = settings.backup_dir / backup_archive.manifest_name_for(archive_name)
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def list_backups(settings: Settings) -> list[BackupInfo]:
    """列出备份目录中的全部 ProxyHub 备份（按时间倒序）。"""
    directory = settings.backup_dir
    if not directory.is_dir():
        return []

    infos: list[BackupInfo] = []
    for entry in sorted(directory.iterdir(), key=lambda item: item.name, reverse=True):
        if not entry.is_file() or not backup_archive.is_backup_archive_name(entry.name):
            continue
        stat = entry.stat()
        manifest = _read_sidecar_manifest(settings, entry.name)
        created_at = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)
        if manifest:
            raw_created = manifest.get("created_at")
            if isinstance(raw_created, str):
                try:
                    created_at = datetime.fromisoformat(raw_created)
                except ValueError:
                    pass

        database_section = manifest.get("database") if manifest else None
        encryption_section = manifest.get("encryption") if manifest else None
        totals = manifest.get("totals") if manifest else None
        entries = manifest.get("entries") if manifest else None

        infos.append(
            BackupInfo(
                name=entry.name,
                size_bytes=stat.st_size,
                created_at=created_at,
                manifest_present=manifest is not None,
                file_count=int(totals.get("file_count", 0)) if isinstance(totals, dict) else 0,
                total_bytes=int(totals.get("total_bytes", 0)) if isinstance(totals, dict) else 0,
                database_revision=(
                    str(database_section.get("alembic_revision"))
                    if isinstance(database_section, dict)
                    and database_section.get("alembic_revision")
                    else None
                ),
                has_config=bool(
                    isinstance(entries, list)
                    and any(
                        isinstance(item, dict)
                        and str(item.get("path", "")).startswith(backup_archive.CONFIG_PREFIX)
                        for item in entries
                    )
                ),
                contains_plaintext_credentials=bool(
                    manifest.get("contains_plaintext_credentials") if manifest else False
                ),
                format_version=int(manifest.get("format_version", 0)) if manifest else 0,
                key_fingerprint=(
                    str(encryption_section.get("key_fingerprint"))
                    if isinstance(encryption_section, dict) and encryption_section.get("key_fingerprint")
                    else None
                ),
            )
        )
    return infos


# --------------------------------------------------------------------------- #
# 创建备份
# --------------------------------------------------------------------------- #

@dataclass
class BackupResult:
    name: str
    format_version: int
    created_at: datetime
    size_bytes: int
    file_count: int
    total_bytes: int
    database_revision: str | None
    node_count: int
    subscription_count: int
    encrypted_field_count: int
    contains_plaintext_credentials: bool
    pruned: tuple[str, ...]

    @property
    def sensitivity(self) -> str:
        return SENSITIVITY_NOTE


@dataclass
class PruneResult:
    removed: tuple[str, ...]
    kept: tuple[str, ...]
    retention_count: int


@dataclass
class DeleteResult:
    name: str
    removed_files: tuple[str, ...]


def create_backup(
    settings: Settings,
    *,
    trigger: str = "manual",
    reason: str = "",
    record: bool = True,
) -> BackupResult:
    """创建一份一致性备份（含归档、清单与保留策略）。"""
    with maintenance_lock(settings, operation="backup"):
        return _build_backup(settings, trigger=trigger, reason=reason, record=record)


def _build_backup(
    settings: Settings, *, trigger: str, reason: str, record: bool = True
) -> BackupResult:
    started = time.monotonic()
    started_at = utcnow()
    name: str | None = None

    try:
        database = sqlite_database_path(settings)
        if database is None:
            raise ValidationError(
                "当前数据库不是 SQLite 文件数据库，暂不支持本地文件级备份"
            )
        if not database.is_file():
            raise ValidationError("数据库文件不存在，无法创建备份")

        settings.ensure_directories()
        stamp = started_at.strftime("%Y%m%dT%H%M%S")
        workdir = settings.data_dir / f".backup-{stamp}-{os.urandom(3).hex()}"
        snapshot = workdir / "db" / "proxyhub.db"
        try:
            workdir.mkdir(parents=True, exist_ok=False)
            sqlite_backup.snapshot_database(database, snapshot)

            report = sqlite_backup.integrity_report(snapshot)
            if report.lower() != "ok":
                raise ValidationError("数据库快照未通过完整性检查，已放弃备份")

            revision = sqlite_backup.read_revision(snapshot)
            node_count = sqlite_backup.count_rows(snapshot, "nodes")
            subscription_count = sqlite_backup.count_rows(snapshot, "subscriptions")
            try:
                encrypted_field_count = len(sqlite_backup.collect_encrypted_payloads(snapshot))
            except Exception:  # noqa: BLE001 - 统计不影响备份本身
                encrypted_field_count = 0

            entries: list[ArchiveEntry] = [
                ArchiveEntry(
                    member=backup_archive.DATABASE_MEMBER,
                    source=snapshot,
                    kind="database",
                    created_at=utcnow(),
                )
            ]
            has_config = False
            if settings.backup_include_config:
                config_dir = settings.resolved_config_dir
                if config_dir.is_dir():
                    for item in sorted(config_dir.rglob("*")):
                        if not item.is_file() or item.is_symlink():
                            continue
                        relative = item.relative_to(config_dir).as_posix()
                        entries.append(
                            ArchiveEntry(
                                member=f"{backup_archive.CONFIG_PREFIX}{relative}",
                                source=item,
                                kind="config",
                                created_at=datetime.fromtimestamp(item.stat().st_mtime, tz=timezone.utc),
                            )
                        )
                    has_config = any(
                        entry.member == f"{backup_archive.CONFIG_PREFIX}{CONFIG_ARTIFACT}"
                        for entry in entries
                    )

            archive_path = settings.backup_dir / backup_archive.new_archive_name(started_at)
            name = archive_path.name
            manifest = backup_archive.build_archive(
                archive_path,
                entries,
                created_at=started_at,
                limits=archive_limits(settings),
                manifest_extra={
                    "app_version": settings.app_version,
                    "environment": settings.environment,
                    "reason": reason or None,
                    "database": {
                        "member": backup_archive.DATABASE_MEMBER,
                        "alembic_revision": revision,
                        "node_count": node_count,
                        "subscription_count": subscription_count,
                    },
                    "encryption": {
                        "configured": encrypted_field_count > 0,
                        "key_fingerprint": current_key_fingerprint(settings),
                        "encrypted_field_count": encrypted_field_count,
                    },
                    "contains_plaintext_credentials": has_config,
                    "sensitivity": SENSITIVITY_NOTE,
                },
            )
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

        sidecar = settings.backup_dir / backup_archive.manifest_name_for(name)
        sidecar.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

        pruned = prune_backups(settings, record=False)

        duration_ms = int((time.monotonic() - started) * 1000)
        logger.info(
            "已创建备份：%s（文件数=%s，大小=%s 字节，迁移版本=%s，保留=%s）",
            name,
            manifest["totals"]["file_count"],
            archive_path.stat().st_size,
            revision,
            settings.backup_retention_count,
        )
        if record:
            append_operation(
                settings,
                operation="backup",
                status="success",
                trigger=trigger,
                backup_name=name,
                duration_ms=duration_ms,
                message="备份创建成功",
                details={
                    "file_count": manifest["totals"]["file_count"],
                    "total_bytes": manifest["totals"]["total_bytes"],
                    "archive_bytes": archive_path.stat().st_size,
                    "database_revision": revision,
                    "node_count": node_count,
                    "subscription_count": subscription_count,
                    "encrypted_field_count": encrypted_field_count,
                    "contains_plaintext_credentials": bool(has_config),
                    "pruned": list(pruned.removed),
                },
            )

        return BackupResult(
            name=name,
            format_version=backup_archive.BACKUP_FORMAT_VERSION,
            created_at=started_at,
            size_bytes=archive_path.stat().st_size,
            file_count=int(manifest["totals"]["file_count"]),
            total_bytes=int(manifest["totals"]["total_bytes"]),
            database_revision=revision,
            node_count=node_count,
            subscription_count=subscription_count,
            encrypted_field_count=encrypted_field_count,
            contains_plaintext_credentials=bool(has_config),
            pruned=tuple(pruned.removed),
        )
    except Exception as exc:
        if record:
            append_operation(
                settings,
                operation="backup",
                status="failed",
                trigger=trigger,
                backup_name=name,
                duration_ms=int((time.monotonic() - started) * 1000),
                error=f"{type(exc).__name__}: {exc}",
            )
        raise


# --------------------------------------------------------------------------- #
# 保留策略与删除
# --------------------------------------------------------------------------- #

def prune_backups(settings: Settings, *, keep: int | None = None, record: bool = True) -> PruneResult:
    """按保留份数删除最旧的备份（归档 + 同名清单）。

    只处理备份目录内、符合 ProxyHub 命名规则的文件；
    其他文件（包括其他目录或手工放置的文件）一律不动。
    """
    retention = settings.backup_retention_count if keep is None else max(int(keep), 1)
    infos = list_backups(settings)
    removed: list[str] = []
    for info in infos[retention:]:
        removed.extend(delete_backup(settings, info.name, record=False).removed_files)

    kept = tuple(info.name for info in infos[:retention])
    if removed:
        logger.info("备份保留策略删除 %s 份旧备份", len(removed) // 2 or len(removed))
    if record:
        append_operation(
            settings,
            operation="prune",
            status="success",
            trigger="manual",
            duration_ms=0,
            message="已按保留策略清理旧备份",
            details={"removed": removed, "kept": list(kept), "retention_count": retention},
        )
    return PruneResult(removed=tuple(removed), kept=kept, retention_count=retention)


def delete_backup(settings: Settings, name: str, *, record: bool = True) -> DeleteResult:
    """删除一份备份及其清单；名称与目录都被严格校验。"""
    target = resolve_backup_path(settings, name)
    removed: list[str] = []
    target.unlink()
    removed.append(target.name)

    sidecar = settings.backup_dir / backup_archive.manifest_name_for(target.name)
    if sidecar.is_file():
        sidecar.unlink()
        removed.append(sidecar.name)

    if record:
        append_operation(
            settings,
            operation="delete",
            status="success",
            trigger="manual",
            backup_name=target.name,
            duration_ms=0,
            message="备份已删除",
            details={"removed_files": removed},
        )
    return DeleteResult(name=target.name, removed_files=tuple(removed))


# --------------------------------------------------------------------------- #
# 校验
# --------------------------------------------------------------------------- #

@dataclass
class BackupVerification:
    name: str
    valid: bool
    format_version: int
    database_revision: str | None
    file_count: int
    total_bytes: int
    has_config: bool
    contains_plaintext_credentials: bool
    encrypted_field_count: int
    encryption_verified: bool
    key_fingerprint: str | None
    current_key_fingerprint: str | None
    warnings: tuple[str, ...] = ()


def _decrypt_check(settings: Settings, database: Path) -> tuple[int, tuple[str, ...]]:
    """真实尝试解密归档内的每一个加密字段。

    * 零条密文（空库或明文时代的数据库）是合法的特殊情况，直接通过；
    * 只要有一条解不开，就拒绝（fail closed），绝不把密文当明文用。
    """
    payloads = sqlite_backup.collect_encrypted_payloads(database)
    warnings: list[str] = []
    if not payloads:
        return 0, tuple(warnings)

    try:
        cipher = get_cipher(settings)
    except CredentialCipherError as exc:
        raise ValidationError(
            "未配置可用的数据加密密钥，无法校验备份中的加密字段，已拒绝该操作"
        ) from exc

    for payload in payloads:
        try:
            if payload.is_json:
                cipher.decrypt_json(payload.value)
            else:
                cipher.decrypt_text(payload.value)
        except CredentialCipherError as exc:
            raise ValidationError(
                "备份中的加密字段无法使用当前加密密钥解密（密钥不匹配或数据损坏），已拒绝该操作"
            ) from exc
    return len(payloads), tuple(warnings)


def _verify_unpacked(
    settings: Settings, validation: ArchiveValidation, unpacked_database: Path
) -> tuple[int, tuple[str, ...]]:
    report = sqlite_backup.integrity_report(unpacked_database)
    if report.lower() != "ok":
        raise ValidationError(f"备份中的数据库未通过完整性检查：{report[:120]}")

    encrypted_count, warnings = _decrypt_check(settings, unpacked_database)

    current = current_key_fingerprint(settings)
    warnings = list(warnings)
    recorded = (validation.key_fingerprint or "").strip().lower()
    active = (current or "").strip().lower()
    if recorded and active and recorded != active and not encrypted_count:
        warnings.append(
            "备份记录的加密密钥指纹与当前密钥不同，但备份内没有加密字段，因此不影响恢复"
        )
    if validation.contains_plaintext_credentials:
        warnings.append(
            f"备份包含生成配置 {CONFIG_ARTIFACT}，其中可能有明文节点凭据，请妥善保管"
        )
    return encrypted_count, tuple(warnings)



def verify_backup(settings: Settings, name: str, *, record: bool = True) -> BackupVerification:
    """只读校验：结构、清单覆盖度、逐文件哈希、SQLite 完整性、加密字段可解密。"""
    archive_path = resolve_backup_path(settings, name)
    stamp = utcnow().strftime("%Y%m%dT%H%M%S")
    workdir = settings.data_dir / f".verify-{stamp}-{os.urandom(3).hex()}"

    try:
        workdir.mkdir(parents=True, exist_ok=False)
        validation = backup_archive.validate_archive(
            archive_path, limits=archive_limits(settings), destination=workdir
        )
        encrypted_count, warnings = _verify_unpacked(
            settings, validation, workdir / backup_archive.DATABASE_MEMBER
        )
    except Exception as exc:
        if record:
            append_operation(
                settings,
                operation="verify",
                status="failed",
                trigger="manual",
                backup_name=name,
                duration_ms=0,
                error=f"{type(exc).__name__}: {exc}",
            )
        raise
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    if record:
        append_operation(
            settings,
            operation="verify",
            status="success",
            trigger="manual",
            backup_name=name,
            duration_ms=0,
            message="备份校验通过",
            details={
                "file_count": validation.file_count,
                "total_bytes": validation.total_bytes,
                "database_revision": validation.database_revision,
                "encrypted_field_count": encrypted_count,
                "warnings": list(warnings),
            },
        )

    return BackupVerification(
        name=archive_path.name,
        valid=True,
        format_version=validation.format_version,
        database_revision=validation.database_revision,
        file_count=validation.file_count,
        total_bytes=validation.total_bytes,
        has_config=validation.has_config,
        contains_plaintext_credentials=validation.contains_plaintext_credentials,
        encrypted_field_count=encrypted_count,
        encryption_verified=True,
        key_fingerprint=validation.key_fingerprint,
        current_key_fingerprint=current_key_fingerprint(settings),
        warnings=warnings,
    )


# --------------------------------------------------------------------------- #
# 恢复
# --------------------------------------------------------------------------- #

@dataclass
class RestoreResult:
    name: str
    status: str
    restored_database: bool
    restored_config: bool
    database_revision: str | None
    schema_upgraded: bool
    node_count: int
    subscription_count: int
    encrypted_field_count: int
    pre_restore_backup: str | None
    duration_ms: int
    message: str
    warnings: tuple[str, ...] = ()


@dataclass
class _SwapState:
    """文件交换的可回滚状态。"""

    database: Path
    config_dir: Path
    moved_database: Path | None = None
    moved_config: Path | None = None
    installed_database: bool = False
    installed_config: bool = False


def _move_aside(source: Path, destination: Path) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        if destination.is_dir():
            shutil.rmtree(destination)
        else:
            destination.unlink()
    shutil.move(str(source), str(destination))
    return destination


def _rollback(state: _SwapState) -> tuple[bool, str]:
    """把数据库与配置目录搬回原样；返回 (是否成功, 说明)。"""
    messages: list[str] = []
    ok = True

    if state.moved_config is not None:
        try:
            if state.config_dir.exists():
                shutil.rmtree(state.config_dir)
            state.config_dir.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(state.moved_config), str(state.config_dir))
            messages.append("配置目录已回滚")
        except OSError as exc:
            ok = False
            messages.append(f"配置目录回滚失败（{type(exc).__name__}）")
    elif state.installed_config:
        try:
            if state.config_dir.exists():
                shutil.rmtree(state.config_dir)
            messages.append("已移除本次安装的配置目录")
        except OSError as exc:
            ok = False
            messages.append(f"清理新配置目录失败（{type(exc).__name__}）")

    if state.moved_database is not None:
        try:
            _remove_sidecars(state.database)
            if state.database.exists():
                state.database.unlink()
            state.database.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(state.moved_database), str(state.database))
            messages.append("数据库已回滚")
        except OSError as exc:
            ok = False
            messages.append(f"数据库回滚失败（{type(exc).__name__}）")
    elif state.installed_database:
        try:
            _remove_sidecars(state.database)
            if state.database.exists():
                state.database.unlink()
            messages.append("已移除本次安装的数据库")
        except OSError as exc:
            ok = False
            messages.append(f"清理新数据库失败（{type(exc).__name__}）")

    return ok, "；".join(messages)


def _stop_scheduler_for_maintenance() -> bool:
    """暂停进程内的订阅自动刷新调度器；返回是否真的停过。

    恢复过程会替换数据库文件，必须阻止本进程内的后台线程继续写库。
    调度器与刷新锁都只覆盖单进程（见 README），多进程部署本阶段不支持。
    """
    from app import scheduler as scheduler_module

    if scheduler_module.get_scheduler() is None:
        return False
    scheduler_module.stop_scheduler()
    if scheduler_module.get_scheduler() is not None:  # pragma: no cover - stop 失败时
        logger.error("调度器未能在超时内停止，恢复过程存在并发写入风险")
        return False
    return True


def _restart_scheduler_after_maintenance(settings: Settings) -> None:
    """恢复结束后按配置重新启动调度器（失败不影响恢复结果）。"""
    from app import scheduler as scheduler_module

    if not settings.scheduler_enabled:
        return
    try:
        scheduler_module.start_scheduler(settings)
    except Exception as exc:  # noqa: BLE001 - 调度器重启失败不应影响恢复结果
        logger.error("恢复后重启调度器失败：%s", type(exc).__name__)


def _known_revisions() -> set[str]:
    from alembic.script import ScriptDirectory

    script = ScriptDirectory.from_config(build_alembic_config())
    return {revision.revision for revision in script.walk_revisions()}


def _align_schema(settings: Settings, revision: str | None) -> bool:
    """把恢复后的数据库对齐到当前迁移版本；返回是否执行了升级。"""
    head = get_head_revision()
    if revision == head:
        return False
    if not revision:
        raise ValidationError("备份中的数据库没有迁移版本信息，已拒绝恢复")
    if revision not in _known_revisions():
        raise ValidationError(
            f"备份中的迁移版本无法识别（{revision}），可能来自更新或更旧的版本，已拒绝恢复"
        )

    from alembic import command

    command.upgrade(build_alembic_config(settings.resolved_database_url), "head")
    logger.info("恢复后的数据库已执行迁移升级：%s → %s", revision, get_head_revision())
    return True


def restore_backup(
    settings: Settings,
    name: str,
    *,
    trigger: str = "manual",
    reason: str = "",
    pre_restore: bool | None = None,
    dispose: Callable[[], None] | None = None,
) -> RestoreResult:
    """按受保护的维护流程恢复一份备份。"""
    started = time.monotonic()
    archive_path = resolve_backup_path(settings, name)
    database = sqlite_database_path(settings)
    if database is None:
        raise ValidationError("当前数据库不是 SQLite 文件数据库，暂不支持本地文件级恢复")

    disposer = dispose or reset_database_state
    make_pre_backup = settings.backup_pre_restore_backup if pre_restore is None else pre_restore
    limits = archive_limits(settings)

    stamp = utcnow().strftime("%Y%m%dT%H%M%S")
    workdir = settings.data_dir / f".restore-{stamp}-{os.urandom(3).hex()}"
    unpack_root = workdir / "unpacked"
    unpacked_db = unpack_root / backup_archive.DATABASE_MEMBER
    unpacked_config = unpack_root / "config"

    state = _SwapState(database=database, config_dir=settings.resolved_config_dir)
    pre_restore_name: str | None = None
    warnings: list[str] = []
    schema_upgraded = False
    encrypted_count = 0
    node_count = 0
    subscription_count = 0
    revision: str | None = None
    installed = False
    scheduler_stopped = False

    with maintenance_lock(settings, operation="restore"):
        try:
            # 1) 解包 + 完整校验（此时完全没有动现有文件）
            validation = backup_archive.validate_archive(
                archive_path, limits=limits, destination=unpack_root
            )
            encrypted_count, warnings = _verify_unpacked(settings, validation, unpacked_db)
            revision = validation.database_revision

            # 2) 进入维护模式：暂停管理写接口与进程内调度器，释放数据库连接（含 WAL/SHM）
            with maintenance_mode():
                scheduler_stopped = _stop_scheduler_for_maintenance()
                disposer()

                # 3) 还原前备份
                if make_pre_backup:
                    try:
                        pre = _build_backup(
                            settings,
                            trigger="restore",
                            reason=f"还原前自动备份（来源：{archive_path.name}）",
                            record=True,
                        )
                        pre_restore_name = pre.name
                    except Exception as exc:  # noqa: BLE001 - 还原前备份失败必须中止恢复
                        raise ValidationError(
                            "创建还原前备份失败，已中止恢复（未改动任何现有数据）"
                        ) from exc

                # 4) 交换数据库文件
                intake = workdir / "intake"
                state.moved_database = _move_aside(database, intake / database.name)
                _remove_sidecars(database)
                database.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(unpacked_db), str(database))
                state.installed_database = True

                # 5) 交换配置目录
                state.moved_config = _move_aside(
                    state.config_dir, intake / state.config_dir.name
                )
                state.config_dir.mkdir(parents=True, exist_ok=True)
                state.installed_config = True
                if unpacked_config.is_dir():
                    for item in sorted(unpacked_config.iterdir()):
                        shutil.move(str(item), str(state.config_dir / item.name))

                # 6) 恢复后校验（失败会抛异常并触发回滚）
                report = sqlite_backup.integrity_report(database)
                if report.lower() != "ok":
                    raise ValidationError(f"恢复后的数据库未通过完整性检查：{report[:120]}")
                encrypted_count, extra_warnings = _decrypt_check(settings, database)
                warnings = list(warnings) + list(extra_warnings)
                node_count = sqlite_backup.count_rows(database, "nodes")
                subscription_count = sqlite_backup.count_rows(database, "subscriptions")

                schema_upgraded = _align_schema(settings, sqlite_backup.read_revision(database))
                revision = sqlite_backup.read_revision(database)

                # 让应用用全新的连接池连接到恢复后的文件
                disposer()
                engine = get_engine()
                with engine.connect() as connection:
                    connection.exec_driver_sql("SELECT 1")
                disposer()

                installed = True
        except Exception as exc:
            rolled_back, rollback_note = _rollback(state) if state.moved_database or state.installed_database else (True, "")
            if rollback_note:
                warnings.append(rollback_note)
            if not rolled_back:
                logger.error("恢复失败且回滚未完全成功，请人工检查数据目录：%s", rollback_note)
            try:
                disposer()
            except Exception:  # noqa: BLE001
                pass
            append_operation(
                settings,
                operation="restore",
                status="failed",
                trigger=trigger,
                backup_name=archive_path.name,
                duration_ms=int((time.monotonic() - started) * 1000),
                error=f"{type(exc).__name__}: {exc}",
                details={
                    "rolled_back": rolled_back,
                    "rollback_note": rollback_note,
                    "pre_restore_backup": pre_restore_name,
                    "reason": reason or None,
                },
            )
            raise
        finally:
            # 调度器必须等到回滚结束之后再恢复，避免它写进一个半成品数据库
            if scheduler_stopped:
                _restart_scheduler_after_maintenance(settings)
            shutil.rmtree(workdir, ignore_errors=True)

    duration_ms = int((time.monotonic() - started) * 1000)
    logger.info(
        "已恢复备份：%s（节点=%s，订阅=%s，迁移版本=%s，schema_upgraded=%s）",
        archive_path.name,
        node_count,
        subscription_count,
        revision,
        schema_upgraded,
    )
    append_operation(
        settings,
        operation="restore",
        status="success",
        trigger=trigger,
        backup_name=archive_path.name,
        duration_ms=duration_ms,
        message="恢复完成并通过恢复后校验",
        details={
            "database_restored": True,
            "config_restored": True,
            "database_revision": revision,
            "schema_upgraded": schema_upgraded,
            "node_count": node_count,
            "subscription_count": subscription_count,
            "encrypted_field_count": encrypted_count,
            "pre_restore_backup": pre_restore_name,
            "reason": reason or None,
            "warnings": list(warnings),
        },
    )

    return RestoreResult(
        name=archive_path.name,
        status="success",
        restored_database=installed,
        restored_config=installed,
        database_revision=revision,
        schema_upgraded=schema_upgraded,
        node_count=node_count,
        subscription_count=subscription_count,
        encrypted_field_count=encrypted_count,
        pre_restore_backup=pre_restore_name,
        duration_ms=duration_ms,
        message="恢复完成并通过恢复后校验",
        warnings=tuple(warnings),
    )
