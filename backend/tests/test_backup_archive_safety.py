"""备份归档的安全边界测试（第四阶段 C）。

覆盖：归档成员路径穿越、绝对路径、盘符路径、反斜杠、重复路径、符号链接、硬链接、
特殊文件、未声明的成员、清单声明缺失、校验和/大小不匹配、格式版本、解包限制，
以及保留策略与删除接口"只动备份目录内的 ProxyHub 备份"的约束。

不使用真实数据、不访问网络。
"""

from __future__ import annotations

import json
import os
import tarfile
from pathlib import Path

import pytest

import backup_helpers
from app.core.config import get_settings
from app.services import backup_archive, backup_service
from app.services.backup_archive import ArchiveLimits, BackupArchiveError
from app.services.errors import ConflictError, NotFoundError, ValidationError


@pytest.fixture(autouse=True)
def clean_backup_state():
    settings = get_settings()
    backup_helpers.reset_backup_state(settings)
    yield
    backup_helpers.reset_backup_state(settings)


def test_valid_archive_passes(tmp_path: Path) -> None:
    archive = tmp_path / "valid.tar.gz"
    backup_helpers.build_backup_archive(archive, config={"mihomo.yaml": b"proxies: []\n"})

    result = backup_archive.validate_archive(archive)

    assert result.format_version == 1
    assert result.file_count == 2
    assert result.has_config is True
    assert result.database_revision == "0004_task_scheduler"
    assert result.total_bytes > 0


def test_validate_extracts_only_declared_files(tmp_path: Path) -> None:
    archive = tmp_path / "valid.tar.gz"
    database = backup_helpers.make_sqlite_database(tmp_path / "scratch.db")
    backup_helpers.build_backup_archive(
        archive, database=database, config={"mihomo.yaml": b"proxies: []\n"}
    )

    destination = tmp_path / "out"
    result = backup_archive.validate_archive(archive, destination=destination)

    assert result.file_count == 2
    assert (destination / "db" / "proxyhub.db").read_bytes() == database
    assert (destination / "config" / "mihomo.yaml").read_bytes() == b"proxies: []\n"


@pytest.mark.parametrize(
    "member_name",
    [
        "../escape.txt",
        "config/../../escape.txt",
        "/etc/passwd",
        "C:/Windows/System32/evil.txt",
        "config\\..\\..\\evil.txt",
    ],
)
def test_unsafe_member_names_are_rejected(tmp_path: Path, member_name: str) -> None:
    archive = tmp_path / "unsafe.tar.gz"
    backup_helpers.build_backup_archive(
        archive,
        extra_members=[{"name": member_name, "data": b"boom", "kind": "file"}],
    )

    with pytest.raises(BackupArchiveError):
        backup_archive.validate_archive(archive)


def test_manifest_entry_with_traversal_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "unsafe-entry.tar.gz"
    backup_helpers.build_backup_archive(
        archive,
        config={"note.txt": b"hello"},
        entry_overrides={"config/note.txt": {"path": "../note.txt"}},
    )

    with pytest.raises(BackupArchiveError):
        backup_archive.validate_archive(archive)


def test_symlink_member_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "symlink.tar.gz"
    backup_helpers.build_backup_archive(
        archive,
        extra_members=[{"name": "config/link", "kind": "symlink", "linkname": "/etc/passwd"}],
    )

    with pytest.raises(BackupArchiveError, match="链接"):
        backup_archive.validate_archive(archive)


def test_hardlink_member_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "hardlink.tar.gz"
    backup_helpers.build_backup_archive(
        archive,
        extra_members=[
            {"name": "config/hard", "kind": "hardlink", "linkname": "db/proxyhub.db"}
        ],
    )

    with pytest.raises(BackupArchiveError, match="链接"):
        backup_archive.validate_archive(archive)


def test_special_file_member_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "fifo.tar.gz"
    backup_helpers.build_backup_archive(
        archive, extra_members=[{"name": "config/pipe", "kind": "fifo"}]
    )

    with pytest.raises(BackupArchiveError, match="特殊文件"):
        backup_archive.validate_archive(archive)


def test_duplicate_member_paths_are_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "duplicate.tar.gz"
    backup_helpers.build_backup_archive(
        archive,
        config={"note.txt": b"a"},
        extra_members=[{"name": "config/note.txt", "data": b"b", "kind": "file"}],
    )

    with pytest.raises(BackupArchiveError, match="重复"):
        backup_archive.validate_archive(archive)


def test_unexpected_top_level_member_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "unexpected.tar.gz"
    backup_helpers.build_backup_archive(
        archive, extra_members=[{"name": "secrets/token.txt", "data": b"x", "kind": "file"}]
    )

    with pytest.raises(BackupArchiveError, match="顶层"):
        backup_archive.validate_archive(archive)


def test_member_missing_from_manifest_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "undeclared.tar.gz"
    backup_helpers.build_backup_archive(
        archive,
        config={"note.txt": b"hello"},
        omit_manifest_entries=("config/note.txt",),
    )

    with pytest.raises(BackupArchiveError, match="未声明"):
        backup_archive.validate_archive(archive)


def test_manifest_declaring_missing_file_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "missing.tar.gz"
    manifest = backup_helpers.build_backup_archive(archive)
    # 清单里额外声明一个并不存在的文件
    manifest["entries"].append(
        {
            "path": "config/ghost.yaml",
            "kind": "config",
            "size": 1,
            "sha256": backup_helpers.sha256_bytes(b"g"),
            "created_at": "2026-10-16T00:00:00+00:00",
        }
    )
    backup_helpers.build_tar(
        archive,
        [
            {"name": "manifest.json", "data": json.dumps(manifest).encode("utf-8")},
            {"name": "db/proxyhub.db", "data": b"SQLite format 3\x00"},
        ],
    )

    with pytest.raises(BackupArchiveError, match="缺少清单中声明"):
        backup_archive.validate_archive(archive)


def test_checksum_mismatch_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "valid.tar.gz"
    backup_helpers.build_backup_archive(archive, config={"mihomo.yaml": b"proxies: []\n"})
    tampered = tmp_path / "tampered.tar.gz"
    backup_helpers.rewrite_archive_member(archive, tampered, "config/mihomo.yaml", b"proxies: []")

    with pytest.raises(BackupArchiveError, match="校验和"):
        backup_archive.validate_archive(tampered)


def test_size_mismatch_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "size.tar.gz"
    backup_helpers.build_backup_archive(
        archive,
        config={"mihomo.yaml": b"proxies: []\n"},
        entry_overrides={"config/mihomo.yaml": {"size": 999}},
    )

    with pytest.raises(BackupArchiveError):
        backup_archive.validate_archive(archive)


def test_missing_manifest_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "no-manifest.tar.gz"
    backup_helpers.build_backup_archive(archive, include_manifest=False)

    with pytest.raises(BackupArchiveError, match="manifest.json"):
        backup_archive.validate_archive(archive)


def test_non_json_manifest_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "bad-manifest.tar.gz"
    backup_helpers.build_tar(
        archive,
        [
            {"name": "manifest.json", "data": b"{not json"},
            {"name": "db/proxyhub.db", "data": b"SQLite format 3\x00"},
        ],
    )

    with pytest.raises(BackupArchiveError, match="JSON"):
        backup_archive.validate_archive(archive)


def test_unsupported_format_version_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "future.tar.gz"
    backup_helpers.build_backup_archive(archive, format_version=99)

    with pytest.raises(BackupArchiveError, match="格式版本"):
        backup_archive.validate_archive(archive)


def test_missing_archive_file_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(BackupArchiveError, match="不存在"):
        backup_archive.validate_archive(tmp_path / "nope.tar.gz")


def test_garbage_archive_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "garbage.tar.gz"
    archive.write_bytes(b"definitely not a gzip stream")

    with pytest.raises(BackupArchiveError):
        backup_archive.validate_archive(archive)


def test_entry_count_limit_is_enforced(tmp_path: Path) -> None:
    archive = tmp_path / "many.tar.gz"
    payload = {f"file-{index}.yaml": b"x" for index in range(6)}
    backup_helpers.build_backup_archive(archive, config=payload)

    with pytest.raises(BackupArchiveError, match="条目数"):
        backup_archive.validate_archive(archive, limits=ArchiveLimits(max_entries=3))


def test_total_size_limit_is_enforced(tmp_path: Path) -> None:
    archive = tmp_path / "big.tar.gz"
    payload = {f"file-{index}.yaml": b"a" * 50 for index in range(4)}
    backup_helpers.build_backup_archive(archive, config=payload)

    with pytest.raises(BackupArchiveError, match="总大小"):
        backup_archive.validate_archive(
            archive, limits=ArchiveLimits(max_entries=100, max_total_bytes=120)
        )


def test_single_file_size_limit_is_enforced(tmp_path: Path) -> None:
    archive = tmp_path / "huge.tar.gz"
    backup_helpers.build_backup_archive(archive, config={"big.yaml": b"a" * 500})

    with pytest.raises(BackupArchiveError, match="大小"):
        backup_archive.validate_archive(
            archive,
            limits=ArchiveLimits(max_entries=100, max_total_bytes=4096, max_file_bytes=100),
        )


def test_directory_member_is_allowed(tmp_path: Path) -> None:
    archive = tmp_path / "with-dir.tar.gz"
    backup_helpers.build_backup_archive(
        archive,
        config={"mihomo.yaml": b"proxies: []\n"},
        extra_members=[{"name": "config/", "kind": "dir"}],
    )

    result = backup_archive.validate_archive(archive)
    assert result.file_count == 2


# --------------------------------------------------------------------------- #
# 保留策略与删除：只能动备份目录内的 ProxyHub 备份
# --------------------------------------------------------------------------- #

def test_backup_name_pattern_only_accepts_proxyhub_names() -> None:
    assert backup_archive.is_backup_archive_name("proxyhub-20261016T101010Z-0123abcd.tar.gz")
    assert not backup_archive.is_backup_archive_name("proxyhub-20261016T101010Z-0123abcd.tar.gz.evil")
    assert not backup_archive.is_backup_archive_name("../proxyhub-20261016T101010Z-0123abcd.tar.gz")
    assert not backup_archive.is_backup_archive_name("other.tar.gz")


@pytest.mark.parametrize(
    "name",
    [
        "../outside.tar.gz",
        "..%2Foutside.tar.gz",
        "/tmp/proxyhub-20261016T101010Z-0123abcd.tar.gz",
        "proxyhub-20261016T101010Z-0123abcd.tar.gz/../../x",
    ],
)
def test_delete_rejects_unsafe_names(name: str) -> None:
    settings = get_settings()
    with pytest.raises(ValidationError):
        backup_service.delete_backup(settings, name)


def test_delete_rejects_missing_backup() -> None:
    settings = get_settings()
    with pytest.raises(NotFoundError):
        backup_service.delete_backup(settings, "proxyhub-20261016T101010Z-0123abcd.tar.gz")


def test_prune_only_touches_proxyhub_archives() -> None:
    settings = get_settings()
    settings.ensure_directories()

    names = [f"proxyhub-2026010{index}T000000Z-ddddddd{index}.tar.gz" for index in range(1, 5)]
    manifests = [backup_archive.manifest_name_for(name) for name in names]
    for name, manifest in zip(names, manifests):
        (settings.backup_dir / name).write_bytes(b"archive")
        (settings.backup_dir / manifest).write_text("{}", encoding="utf-8")
    for stray in ("keep-me.txt", "notes.md"):
        (settings.backup_dir / stray).write_text("keep", encoding="utf-8")

    result = backup_service.prune_backups(settings, keep=2, record=False)

    remaining = sorted(item.name for item in settings.backup_dir.iterdir())
    # 只删除最早的两份归档及其清单，其他文件一律不动
    assert set(result.removed) == {names[0], names[1], manifests[0], manifests[1]}
    assert "keep-me.txt" in remaining and "notes.md" in remaining
    assert names[2] in remaining and names[3] in remaining
    assert manifests[2] in remaining and manifests[3] in remaining


def test_prune_keeps_newest_first() -> None:
    settings = get_settings()
    settings.ensure_directories()
    names = [f"proxyhub-2026010{index}T000000Z-cccccccc.tar.gz" for index in range(1, 5)]
    for name in names:
        (settings.backup_dir / name).write_bytes(b"x")

    result = backup_service.prune_backups(settings, keep=1, record=False)

    assert result.kept == (names[-1],)
    assert set(result.removed) == set(names[:-1])


def test_maintenance_lock_blocks_concurrent_operation() -> None:
    settings = get_settings()
    settings.ensure_directories()

    with backup_service.maintenance_lock(settings, operation="test"):
        with pytest.raises(ConflictError):
            with backup_service.maintenance_lock(settings, operation="test-2"):
                pass

    lock_path = settings.data_dir / backup_service.MAINTENANCE_LOCK_NAME
    assert not lock_path.exists()


def test_stale_maintenance_lock_is_taken_over() -> None:
    settings = get_settings()
    settings.ensure_directories()
    lock_path = settings.data_dir / backup_service.MAINTENANCE_LOCK_NAME
    lock_path.write_text("pid=1 operation=dead", encoding="utf-8")
    # 把 mtime 设为很早以前，模拟一次崩溃留下的残留锁
    os.utime(lock_path, (0, 0))

    with backup_service.maintenance_lock(settings, operation="after-stale"):
        assert lock_path.exists()

    assert not lock_path.exists()


def test_maintenance_gate_marks_process_state() -> None:
    assert backup_service.maintenance_active() is False
    with backup_service.maintenance_mode():
        assert backup_service.maintenance_active() is True
    assert backup_service.maintenance_active() is False


def test_tarfile_never_extracted_with_members_outside_root(tmp_path: Path) -> None:
    """解包只写目标目录；归档里的越界成员必须在校验阶段就被拒绝。"""
    archive = tmp_path / "escape.tar.gz"
    backup_helpers.build_backup_archive(archive, config={"ok.txt": b"x"})
    destination = tmp_path / "out"
    backup_archive.validate_archive(archive, destination=destination)

    written = sorted(path.relative_to(destination).as_posix() for path in destination.rglob("*"))
    assert written == ["config", "config/ok.txt", "db", "db/proxyhub.db"]
    assert not (tmp_path / "escape.txt").exists()
    with tarfile.open(archive, "r:gz") as handle:  # 归档本身保持只读使用
        assert handle.getnames()
