"""备份与恢复测试的公共工具。

只放普通函数（不放夹具），避免与 conftest 的夹具定义重复执行。
测试模块通过 `import backup_helpers` 使用（pytest 会把 tests/ 加入 sys.path）。
"""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import sqlite3
import tarfile
from pathlib import Path
from typing import Any

from app.core.config import Settings
from app.services import backup_service

MANIFEST_NAME = "manifest.json"
DATABASE_MEMBER = "db/proxyhub.db"


def reset_backup_state(settings: Settings) -> None:
    """清理备份目录、审计日志、维护锁与临时工作目录（仅用于测试）。"""
    backup_service.reset_maintenance_state()

    for directory in (settings.backup_dir,):
        if directory.is_dir():
            for item in directory.iterdir():
                if item.is_dir():
                    shutil.rmtree(item, ignore_errors=True)
                else:
                    item.unlink(missing_ok=True)

    (settings.log_dir / backup_service.OPERATIONS_LOG_NAME).unlink(missing_ok=True)
    (settings.data_dir / backup_service.MAINTENANCE_LOCK_NAME).unlink(missing_ok=True)
    for pattern in (".backup-*", ".restore-*", ".verify-*"):
        for item in settings.data_dir.glob(pattern):
            shutil.rmtree(item, ignore_errors=True)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_sqlite_database(path: Path, *, revision: str | None = "0004_task_scheduler") -> bytes:
    """造一个最小的 SQLite 数据库（含 alembic_version），返回文件字节。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    connection = sqlite3.connect(str(path))
    try:
        if revision is not None:
            connection.execute("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL)")
            connection.execute("INSERT INTO alembic_version VALUES (?)", (revision,))
            connection.commit()
    finally:
        connection.close()
    data = path.read_bytes()
    path.unlink(missing_ok=True)
    return data


def build_tar(path: Path, members: list[dict[str, Any]]) -> None:
    """按成员描述构造 tar.gz，可精确制造符号链接/硬链接/特殊文件等条目。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as handle:
        for spec in members:
            info = tarfile.TarInfo(name=spec["name"])
            kind = spec.get("kind", "file")
            if kind == "file":
                data = spec.get("data", b"")
                info.size = len(data)
                handle.addfile(info, io.BytesIO(data))
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                handle.addfile(info)
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = spec.get("linkname", "/etc/passwd")
                handle.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = spec.get("linkname", DATABASE_MEMBER)
                handle.addfile(info)
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
                handle.addfile(info)
            else:  # pragma: no cover - 测试自身使用错误
                raise ValueError(f"未知成员类型：{kind}")


def build_backup_archive(
    path: Path,
    *,
    database: bytes | None = None,
    config: dict[str, bytes] | None = None,
    revision: str | None = "0004_task_scheduler",
    format_version: int = 1,
    include_manifest: bool = True,
    omit_manifest_entries: tuple[str, ...] = (),
    entry_overrides: dict[str, dict[str, Any]] | None = None,
    manifest_overrides: dict[str, Any] | None = None,
    extra_members: list[dict[str, Any]] | None = None,
    database_member: str = DATABASE_MEMBER,
    tmp_dir: Path | None = None,
) -> dict[str, Any]:
    """构造一个结构完整的归档（默认合法），供测试定向破坏某一处。"""
    if database is None:
        scratch = (tmp_dir or path.parent) / "_scratch.db"
        database = make_sqlite_database(scratch, revision=revision)

    files: list[tuple[str, bytes]] = [(database_member, database)]
    for name, data in (config or {}).items():
        files.append((f"config/{name}", data))

    entries: list[dict[str, Any]] = [
        {
            "path": name,
            "kind": "database" if name.startswith("db/") else "config",
            "size": len(data),
            "sha256": sha256_bytes(data),
            "created_at": "2026-10-16T00:00:00+00:00",
        }
        for name, data in files
    ]
    entries = [item for item in entries if item["path"] not in omit_manifest_entries]
    for item in entries:
        if entry_overrides and item["path"] in entry_overrides:
            item.update(entry_overrides[item["path"]])

    manifest: dict[str, Any] = {
        "format_version": format_version,
        "app": "ProxyHub",
        "created_at": "2026-10-16T00:00:00+00:00",
        "database": {"member": database_member, "alembic_revision": revision},
        "entries": entries,
        "totals": {
            "file_count": len(entries),
            "total_bytes": sum(int(item["size"]) for item in entries),
        },
    }
    if manifest_overrides:
        manifest.update(manifest_overrides)

    members: list[dict[str, Any]] = []
    if include_manifest:
        members.append(
            {"name": MANIFEST_NAME, "data": json.dumps(manifest, ensure_ascii=False).encode("utf-8")}
        )
    for name, data in files:
        members.append({"name": name, "data": data})
    members.extend(extra_members or [])
    build_tar(path, members)
    return manifest


def rewrite_archive_member(source: Path, destination: Path, member: str, new_data: bytes) -> None:
    """把归档里的某个成员替换为新的内容（清单保持不变），用于制造校验和不匹配。"""
    with tarfile.open(source, "r:gz") as handle:
        members = handle.getmembers()
        payloads = [(info.name, handle.extractfile(info).read()) for info in members]

    with tarfile.open(destination, "w:gz") as handle:
        for name, data in payloads:
            info = tarfile.TarInfo(name=name)
            blob = new_data if name == member else data
            info.size = len(blob)
            handle.addfile(info, io.BytesIO(blob))


def read_archive_members(path: Path) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    with tarfile.open(path, "r:gz") as handle:
        for info in handle.getmembers():
            if info.isfile():
                stream = handle.extractfile(info)
                result[info.name] = stream.read() if stream is not None else b""
    return result


def node_count(settings: Settings) -> int:
    from app.db.session import get_session_factory
    from app.models.node import Node
    from sqlalchemy import func, select

    session = get_session_factory()()
    try:
        return int(session.scalar(select(func.count()).select_from(Node)) or 0)
    finally:
        session.close()


def subscription_count(settings: Settings) -> int:
    from app.db.session import get_session_factory
    from app.models.subscription import Subscription
    from sqlalchemy import func, select

    session = get_session_factory()()
    try:
        return int(session.scalar(select(func.count()).select_from(Subscription)) or 0)
    finally:
        session.close()
