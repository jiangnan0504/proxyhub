"""备份归档（tar.gz）的写入、校验与安全解包（第四阶段 C）。

归档格式（备份格式版本 1）：

    manifest.json          归档清单，必须是归档内第一个成员
    db/proxyhub.db         SQLite 一致性快照（sqlite3 在线备份 API 生成）
    config/...             生成的 Mihomo 配置（可能含明文节点凭据）

清单覆盖归档内的**全部**文件，逐条记录相对路径、大小、SHA-256 与创建时间，
并在顶层记录数据库迁移版本（alembic_revision）与备份格式版本（format_version）。

安全要求（对应"恢复时拒绝路径穿越、重复路径、符号链接及不允许的归档条目"）：
* 只接受普通文件与目录，拒绝符号链接、硬链接、字符/块设备、FIFO 与其他特殊成员；
* 拒绝绝对路径、盘符路径、含 .. 的路径、反斜杠路径与空路径；
* 只允许 manifest.json、db/、config/ 三类顶层条目；
* 拒绝重复成员路径（含大小写归一后的重复）；
* 限制成员数量、单个成员大小与解压总字节数，防止恶意归档写爆磁盘；
* 解包时逐个成员流式读取并按"目标路径必须是解包目录的子路径"二次校验，
  绝不调用 tarfile.extractall（它会把符号链接之类的成员一并还原）。
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import tarfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from app.services.errors import ServiceError

BACKUP_FORMAT_VERSION = 1
MANIFEST_NAME = "manifest.json"
DATABASE_MEMBER = "db/proxyhub.db"
CONFIG_PREFIX = "config/"
ALLOWED_TOP_LEVEL = frozenset({"manifest.json", "db", "config"})

# 备份文件命名：proxyhub-<UTC 时间戳>-<随机后缀>.tar.gz
ARCHIVE_NAME_RE = re.compile(r"^proxyhub-\d{8}T\d{6}Z-[0-9a-f]{8}\.tar\.gz$")
MANIFEST_SUFFIX = ".manifest.json"

CHUNK_SIZE = 1024 * 1024


class BackupArchiveError(ServiceError):
    """归档缺失、损坏、格式不合法或含不安全条目。"""

    status_code = 422
    code = "backup_archive_invalid"


@dataclass(frozen=True)
class ArchiveLimits:
    """解包限制，用于防止恶意归档导致磁盘耗尽。"""

    max_entries: int = 2048
    max_total_bytes: int = 1024 * 1024 * 1024
    max_file_bytes: int = 512 * 1024 * 1024

    def check_count(self, count: int) -> None:
        if count > self.max_entries:
            raise BackupArchiveError(
                f"归档条目数超出限制（{count} > {self.max_entries}），已拒绝解包"
            )

    def check_total(self, total: int, *, member: str = "") -> None:
        if total > self.max_total_bytes:
            raise BackupArchiveError(
                f"归档解压后总大小超出限制（{total} > {self.max_total_bytes}），已拒绝解包"
            )
        if member and total > self.max_file_bytes:
            raise BackupArchiveError(
                f"归档成员 {member} 超出单文件大小限制（{total} > {self.max_file_bytes}），已拒绝解包"
            )


@dataclass(frozen=True)
class ArchiveEntry:
    """一个待归档的文件。"""

    member: str
    source: Path
    kind: str = "config"
    created_at: datetime | None = None


@dataclass(frozen=True)
class ArchiveValidation:
    """一次归档校验的结果（不包含任何凭据内容）。"""

    manifest: dict[str, Any]
    entries: tuple[dict[str, Any], ...] = ()
    file_count: int = 0
    total_bytes: int = 0
    database_revision: str | None = None
    has_config: bool = False
    warnings: tuple[str, ...] = field(default=())

    @property
    def format_version(self) -> int:
        return int(self.manifest.get("format_version") or 0)

    @property
    def key_fingerprint(self) -> str | None:
        encryption = self.manifest.get("encryption")
        if isinstance(encryption, dict):
            value = encryption.get("key_fingerprint")
            if isinstance(value, str) and value:
                return value
        return None

    @property
    def contains_plaintext_credentials(self) -> bool:
        return bool(self.manifest.get("contains_plaintext_credentials"))


def is_backup_archive_name(name: str) -> bool:
    """是否为 ProxyHub 生成的备份文件名（用于保留策略与删除的准入判定）。"""
    return bool(ARCHIVE_NAME_RE.match(name or ""))


def manifest_name_for(archive_name: str) -> str:
    return f"{archive_name}{MANIFEST_SUFFIX}"


def new_archive_name(now: datetime) -> str:
    stamp = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"proxyhub-{stamp}-{os.urandom(4).hex()}.tar.gz"


def sha256_file(path: Path) -> tuple[str, int]:
    """返回 (sha256, 字节数)。"""
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat()


def build_archive(
    archive_path: Path,
    entries: Iterable[ArchiveEntry],
    *,
    manifest_extra: dict[str, Any],
    created_at: datetime,
    limits: ArchiveLimits | None = None,
) -> dict[str, Any]:
    """写出 tar.gz 与独立清单文件，返回清单内容。

    每个成员只从磁盘读取一次，哈希与归档内容来自同一份字节，
    因此清单里的 SHA-256 一定与归档内容一致。
    """
    effective_limits = limits or ArchiveLimits()
    records: list[dict[str, Any]] = []
    payloads: list[tuple[str, bytes, datetime]] = []

    for entry in entries:
        if not entry.source.is_file():
            raise BackupArchiveError(f"待归档文件不存在：{entry.member}")
        data = entry.source.read_bytes()
        effective_limits.check_total(len(data), member=entry.member)
        payloads.append((entry.member, data, entry.created_at or created_at))
        records.append(
            {
                "path": entry.member,
                "kind": entry.kind,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "created_at": _iso(entry.created_at or created_at),
            }
        )

    effective_limits.check_count(len(records) + 1)
    total_bytes = sum(len(data) for _, data, _ in payloads)

    manifest: dict[str, Any] = {
        "format_version": BACKUP_FORMAT_VERSION,
        "app": "ProxyHub",
        "created_at": _iso(created_at),
        "entries": records,
        "totals": {"file_count": len(records), "total_bytes": total_bytes},
    }
    manifest.update(manifest_extra)

    manifest_bytes = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")

    archive_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = archive_path.with_name(f"{archive_path.name}.tmp")
    try:
        with tarfile.open(temporary, "w:gz") as handle:
            _add_bytes(handle, MANIFEST_NAME, manifest_bytes, created_at)
            for member, data, moment in payloads:
                _add_bytes(handle, member, data, moment)
        os.replace(temporary, archive_path)
    except Exception:
        if temporary.exists():
            temporary.unlink()
        raise

    return manifest


def _add_bytes(handle: tarfile.TarFile, member: str, data: bytes, moment: datetime) -> None:
    info = tarfile.TarInfo(name=member)
    info.size = len(data)
    info.mtime = int(moment.timestamp())
    info.mode = 0o600
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    handle.addfile(info, io.BytesIO(data))


def _normalized_member_name(name: str) -> str:
    """校验并归一化归档成员路径；不安全的名字一律抛错。"""
    raw = (name or "").strip()
    if not raw:
        raise BackupArchiveError("归档中存在空路径条目，已拒绝")

    normalized = raw.replace("\\", "/")
    if normalized != raw:
        raise BackupArchiveError(f"归档成员路径含反斜杠，已拒绝：{raw}")
    if raw.startswith("/") or normalized.startswith("/"):
        raise BackupArchiveError(f"归档成员为绝对路径，已拒绝：{raw}")
    if re.match(r"^[A-Za-z]:", normalized):
        raise BackupArchiveError(f"归档成员含盘符，已拒绝：{raw}")
    if any(ord(character) < 32 for character in normalized):
        raise BackupArchiveError("归档成员路径含控制字符，已拒绝")

    path = PurePosixPath(normalized)
    parts = [part for part in path.parts if part not in ("", ".")]
    if not parts:
        raise BackupArchiveError("归档成员路径为空，已拒绝")
    if any(part == ".." for part in parts):
        raise BackupArchiveError(f"归档成员路径含上一级引用，已拒绝：{raw}")
    if parts[0] not in ALLOWED_TOP_LEVEL:
        raise BackupArchiveError(f"归档中存在不允许的顶层条目，已拒绝：{raw}")
    return "/".join(parts)


def _open_archive(archive_path: Path) -> tarfile.TarFile:
    try:
        return tarfile.open(archive_path, "r:gz")
    except (tarfile.TarError, OSError) as exc:
        raise BackupArchiveError(f"归档无法读取：{type(exc).__name__}") from exc


def _collect_members(
    handle: tarfile.TarFile, limits: ArchiveLimits
) -> tuple[dict[str, tarfile.TarInfo], dict[str, Any]]:
    """校验全部成员并读取清单；返回 (成员表, 清单)。"""
    try:
        members = handle.getmembers()
    except (tarfile.TarError, OSError) as exc:
        raise BackupArchiveError(f"归档结构损坏：{type(exc).__name__}") from exc

    limits.check_count(len(members))

    collected: dict[str, tarfile.TarInfo] = {}
    seen: set[str] = set()
    for member in members:
        if member.isdir():
            _normalized_member_name(member.name)
            continue
        if member.issym() or member.islnk():
            raise BackupArchiveError(f"归档含符号链接或硬链接，已拒绝：{member.name}")
        if member.ischr() or member.isblk() or member.isfifo() or member.isdev():
            raise BackupArchiveError(f"归档含特殊文件，已拒绝：{member.name}")
        if not member.isfile():
            raise BackupArchiveError(f"归档含不受支持的成员类型，已拒绝：{member.name}")

        normalized = _normalized_member_name(member.name)
        key = normalized.casefold()
        if key in seen:
            raise BackupArchiveError(f"归档存在重复成员路径，已拒绝：{member.name}")
        seen.add(key)
        limits.check_total(member.size, member=normalized)
        collected[normalized] = member

    if MANIFEST_NAME not in collected:
        raise BackupArchiveError("归档缺少清单文件 manifest.json，已拒绝")

    manifest_bytes = _read_member(handle, collected[MANIFEST_NAME], limits)
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise BackupArchiveError("归档清单不是合法 JSON，已拒绝") from exc
    if not isinstance(manifest, dict):
        raise BackupArchiveError("归档清单格式不合法，已拒绝")

    return collected, manifest


def _read_member(
    handle: tarfile.TarFile, member: tarfile.TarInfo, limits: ArchiveLimits, *, max_bytes: int | None = None
) -> bytes:
    stream = handle.extractfile(member)
    if stream is None:
        raise BackupArchiveError(f"归档成员无法读取：{member.name}")

    limit = limits.max_file_bytes if max_bytes is None else max_bytes
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = stream.read(CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise BackupArchiveError(f"归档成员超出单文件大小限制，已拒绝：{member.name}")
            if total > limits.max_total_bytes:
                raise BackupArchiveError(f"归档成员超出解压总量限制，已拒绝：{member.name}")
            chunks.append(chunk)
    finally:
        stream.close()
    return b"".join(chunks)


def _expected_entries(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    raw_entries = manifest.get("entries")
    if not isinstance(raw_entries, list):
        raise BackupArchiveError("归档清单缺少 entries，已拒绝")

    expected: dict[str, dict[str, Any]] = {}
    for item in raw_entries:
        if not isinstance(item, dict):
            raise BackupArchiveError("归档清单中的条目格式不合法，已拒绝")
        path = item.get("path")
        if not isinstance(path, str) or not path:
            raise BackupArchiveError("归档清单中的条目缺少路径，已拒绝")
        normalized = _normalized_member_name(path)
        if normalized == MANIFEST_NAME:
            raise BackupArchiveError("归档清单不应把自身列入条目，已拒绝")
        if normalized.casefold() in {key.casefold() for key in expected}:
            raise BackupArchiveError(f"归档清单存在重复条目，已拒绝：{path}")
        expected[normalized] = item
    return expected


def _validate_member_paths(
    collected: dict[str, tarfile.TarInfo], expected: dict[str, dict[str, Any]]
) -> None:
    actual = set(collected)
    if MANIFEST_NAME in actual:
        actual.discard(MANIFEST_NAME)
    missing = set(expected) - actual
    if missing:
        raise BackupArchiveError(f"归档缺少清单中声明的文件，已拒绝：{sorted(missing)[0]}")
    extra = actual - set(expected)
    if extra:
        raise BackupArchiveError(f"归档中存在清单未声明的文件，已拒绝：{sorted(extra)[0]}")


def validate_archive(
    archive_path: Path, *, limits: ArchiveLimits | None = None, destination: Path | None = None
) -> ArchiveValidation:
    """校验归档结构、逐文件哈希，可选解包到 destination。

    校验与解包走同一条代码路径，避免"校验通过但解包不安全"的偏差。
    """
    effective_limits = limits or ArchiveLimits()
    if not archive_path.is_file():
        raise BackupArchiveError("备份文件不存在")

    with _open_archive(archive_path) as handle:
        collected, manifest = _collect_members(handle, effective_limits)
        expected = _expected_entries(manifest)
        _validate_member_paths(collected, expected)

        if int(manifest.get("format_version") or 0) != BACKUP_FORMAT_VERSION:
            raise BackupArchiveError(
                f"不支持的备份格式版本：{manifest.get('format_version')!r}（当前支持 {BACKUP_FORMAT_VERSION}）"
            )

        warnings: list[str] = []
        total_bytes = 0
        validated_entries: list[dict[str, Any]] = []
        root = destination.resolve() if destination is not None else None

        for path, item in expected.items():
            member = collected[path]
            declared = item.get("sha256")
            data = _read_member(handle, member, effective_limits)
            digest = hashlib.sha256(data).hexdigest()
            if not isinstance(declared, str) or digest != declared.lower():
                raise BackupArchiveError(f"归档成员校验和不匹配，已拒绝：{path}")
            if item.get("size") is not None and int(item["size"]) != len(data):
                raise BackupArchiveError(f"归档成员大小与清单不一致，已拒绝：{path}")

            total_bytes += len(data)
            effective_limits.check_total(total_bytes)

            if root is not None:
                target = (root / PurePosixPath(path)).resolve()
                if root != target and root not in target.parents:
                    raise BackupArchiveError(f"归档成员将写到解包目录之外，已拒绝：{path}")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)

            validated_entries.append(dict(item))

        database_section = manifest.get("database")
        has_config = any(str(item.get("path", "")).startswith(CONFIG_PREFIX) for item in validated_entries)
        if not isinstance(database_section, dict):
            raise BackupArchiveError("归档清单缺少数据库信息，已拒绝")
        database_member = database_section.get("member")
        if not isinstance(database_member, str) or _normalized_member_name(database_member) not in expected:
            raise BackupArchiveError("归档清单中的数据库文件未被正确声明，已拒绝")

        revision = database_section.get("alembic_revision")
        return ArchiveValidation(
            manifest=manifest,
            entries=tuple(validated_entries),
            file_count=len(validated_entries),
            total_bytes=total_bytes,
            database_revision=str(revision) if revision else None,
            has_config=has_config,
            warnings=tuple(warnings),
        )
