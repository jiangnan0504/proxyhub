"""备份与恢复服务测试（第四阶段 C）。

覆盖：
* 归档内容与清单（一致性快照、逐文件 SHA-256、格式版本、迁移版本）；
* WAL 模式下的一致性（不能用"直接复制主库文件"糊弄过去）；
* 备份默认不包含 .env、日志与加密密钥；
* 校验与恢复的失败保护（校验和不匹配、迁移版本无法识别、密钥不匹配）；
* 空库（无加密字段）这一合法特殊情况；
* 恢复的维护流程（还原前备份、回滚、恢复后校验）；
* 独立审计日志（不放在会被恢复覆盖的数据库里）与脱敏。

所有测试都在 conftest 的临时数据库上运行，不接触真实数据、不访问网络。
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

import backup_helpers
from app.core.config import get_settings
from app.db.alembic_utils import get_head_revision
from app.core.crypto import CredentialCipher, generate_encryption_key
from app.services import backup_archive, backup_service, config_store
from app.services.backup_archive import BackupArchiveError
from app.services.errors import ConflictError, MaintenanceError, NotFoundError, ValidationError

SECRET_URL = "https://sub.example.com/9f8e7d6c5b4a1"
SECRET_UUID = "11111111-2222-3333-4444-555555555555"


@pytest.fixture(autouse=True)
def clean_backup_state():
    settings = get_settings()
    backup_helpers.reset_backup_state(settings)
    yield
    backup_helpers.reset_backup_state(settings)


def _seed(session_factory, *, url: str = SECRET_URL) -> None:
    from app.models.node import Node
    from app.models.subscription import Subscription

    session = session_factory()
    try:
        session.add(Subscription(name="机场A", url=url))
        session.add(
            Node(
                name="n1",
                protocol="vless",
                server="a.example.com",
                port=443,
                params={"uuid": SECRET_UUID},
                fingerprint="fp-1",
            )
        )
        session.commit()
    finally:
        session.close()


def _seed_vps(session_factory) -> None:
    from app.models.vps import VpsPanel, VpsServer

    session = session_factory()
    try:
        server = VpsServer(
            name="vps-a",
            host="203.0.113.20",
            ssh_user="root",
            auth_method="password",
            password="ssh-plaintext-secret",
        )
        session.add(server)
        session.flush()
        session.add(
            VpsPanel(
                server_id=server.id,
                port=2053,
                web_base_path="/panel",
                username="admin",
                password="panel-plaintext-secret",
            )
        )
        session.commit()
    finally:
        session.close()


def _add_node(session_factory, name: str, fingerprint: str) -> None:
    from app.models.node import Node

    session = session_factory()
    try:
        session.add(
            Node(
                name=name,
                protocol="trojan",
                server=f"{name}.example.com",
                port=8443,
                params={"password": "p"},
                fingerprint=fingerprint,
            )
        )
        session.commit()
    finally:
        session.close()


# --------------------------------------------------------------------------- #
# 创建备份
# --------------------------------------------------------------------------- #

def test_create_backup_writes_archive_manifest_and_metadata(session_factory) -> None:
    settings = get_settings()
    _seed(session_factory)
    config_store.save_config(settings, "proxies:\n  - name: n1\n")

    result = backup_service.create_backup(settings, reason="unit")

    archive = settings.backup_dir / result.name
    sidecar = settings.backup_dir / backup_archive.manifest_name_for(result.name)
    assert archive.is_file()
    assert sidecar.is_file()
    assert result.file_count == 2
    assert result.node_count == 1
    assert result.subscription_count == 1
    assert result.encrypted_field_count == 2  # 订阅地址 + 节点参数
    assert result.contains_plaintext_credentials is True
    assert result.database_revision == get_head_revision()
    assert result.format_version == backup_archive.BACKUP_FORMAT_VERSION

    members = backup_helpers.read_archive_members(archive)
    assert set(members) == {"manifest.json", "db/proxyhub.db", "config/mihomo.yaml"}

    manifest = json.loads(members["manifest.json"])
    assert json.loads(sidecar.read_text(encoding="utf-8")) == manifest
    assert manifest["format_version"] == backup_archive.BACKUP_FORMAT_VERSION
    assert manifest["database"]["alembic_revision"] == get_head_revision()
    assert manifest["contains_plaintext_credentials"] is True

    by_path = {item["path"]: item for item in manifest["entries"]}
    assert set(by_path) == {"db/proxyhub.db", "config/mihomo.yaml"}
    for item in manifest["entries"]:
        assert item["sha256"] == backup_helpers.sha256_bytes(members[item["path"]])
        assert item["size"] == len(members[item["path"]])
        assert item["created_at"]


def test_backup_excludes_env_logs_and_encryption_key(session_factory, encryption_key: str) -> None:
    settings = get_settings()
    _seed(session_factory)
    env_file = settings.data_dir / ".env"
    env_file.write_text("PROXYHUB_ADMIN_PASSWORD=super-secret-password\n", encoding="utf-8")
    settings.log_dir.mkdir(parents=True, exist_ok=True)
    (settings.log_dir / "proxyhub.log").write_text("secret log line\n", encoding="utf-8")

    try:
        result = backup_service.create_backup(settings, reason="exclude")
        members = backup_helpers.read_archive_members(settings.backup_dir / result.name)

        assert set(members) == {"manifest.json", "db/proxyhub.db"}
        blob = b"".join(members.values())
        assert b"super-secret-password" not in blob
        assert b"secret log line" not in blob
        assert encryption_key.encode("ascii") not in blob
    finally:
        env_file.unlink(missing_ok=True)


def test_backup_is_wal_consistent_and_not_a_plain_file_copy(session_factory) -> None:
    settings = get_settings()
    database = backup_service.sqlite_database_path(settings)
    assert database is not None and database.is_file()

    marker = "wal-consistency-marker-9f8e7d6c"
    connection = sqlite3.connect(str(database))
    try:
        connection.execute("PRAGMA wal_autocheckpoint=0")
        mode = str(connection.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        connection.execute(
            "INSERT INTO nodes (name, protocol, server, port, params, enabled, origin,"
            " manual_override, fingerprint, created_at, updated_at)"
            " VALUES (?, 'vless', 'wal.example.com', 443, ?, 1, 'manual', 0, ?,"
            " '2026-10-16 00:00:00', '2026-10-16 00:00:00')",
            (marker, json.dumps({"uuid": marker}), f"fp-{marker}"),
        )
        connection.commit()

        wal_path = database.with_name(f"{database.name}-wal")
        assert mode == "wal"
        assert wal_path.is_file() and wal_path.stat().st_size > 0
        # 提交后的数据此刻只在 WAL 里，主库文件还是旧内容：
        # 直接复制主库文件一定会漏掉这一行，只有走在线备份 API 才拿得到。
        assert marker.encode("utf-8") not in database.read_bytes()

        result = backup_service.create_backup(settings, reason="wal")
        members = backup_helpers.read_archive_members(settings.backup_dir / result.name)
        snapshot = members["db/proxyhub.db"]

        assert marker.encode("utf-8") in snapshot
        # 快照是自包含的单文件：不带 -wal / -shm 伴生文件
        assert "db/proxyhub.db-wal" not in members
        assert "db/proxyhub.db-shm" not in members
        assert result.node_count == 1
    finally:
        connection.close()


def test_create_backup_conflicts_with_running_maintenance(session_factory) -> None:
    settings = get_settings()
    _seed(session_factory)

    with backup_service.maintenance_lock(settings, operation="restore"):
        with pytest.raises(ConflictError):
            backup_service.create_backup(settings, reason="conflict")


def test_list_backups_reads_sidecar_metadata(session_factory) -> None:
    settings = get_settings()
    _seed(session_factory)
    result = backup_service.create_backup(settings, reason="list")

    infos = backup_service.list_backups(settings)

    assert [info.name for info in infos] == [result.name]
    info = infos[0]
    assert info.manifest_present is True
    assert info.file_count == 1
    assert info.database_revision == get_head_revision()
    assert info.format_version == backup_archive.BACKUP_FORMAT_VERSION
    assert info.contains_plaintext_credentials is False
    assert info.size_bytes == (settings.backup_dir / result.name).stat().st_size
    assert "敏感" in info.sensitivity


def test_list_backups_survives_broken_manifest(session_factory) -> None:
    settings = get_settings()
    _seed(session_factory)
    result = backup_service.create_backup(settings, reason="broken-manifest")
    sidecar = settings.backup_dir / backup_archive.manifest_name_for(result.name)
    sidecar.write_text("{ not json", encoding="utf-8")

    infos = backup_service.list_backups(settings)

    assert len(infos) == 1
    assert infos[0].manifest_present is False


# --------------------------------------------------------------------------- #
# 校验
# --------------------------------------------------------------------------- #

def test_verify_backup_reports_metadata(session_factory) -> None:
    settings = get_settings()
    _seed(session_factory)
    result = backup_service.create_backup(settings, reason="verify")

    verification = backup_service.verify_backup(settings, result.name)

    assert verification.valid is True
    assert verification.encryption_verified is True
    assert verification.encrypted_field_count == 2
    assert verification.database_revision == get_head_revision()
    assert verification.current_key_fingerprint == verification.key_fingerprint


def test_verify_backup_detects_tampering(session_factory, tmp_path: Path) -> None:
    settings = get_settings()
    _seed(session_factory)
    result = backup_service.create_backup(settings, reason="tamper")
    archive = settings.backup_dir / result.name
    tampered = tmp_path / "tampered.tar.gz"
    backup_helpers.rewrite_archive_member(archive, tampered, "db/proxyhub.db", b"corrupted payload")
    shutil.copy2(tampered, archive)

    with pytest.raises(BackupArchiveError):
        backup_service.verify_backup(settings, result.name)


def test_verify_fails_closed_without_encryption_key(session_factory, monkeypatch) -> None:
    settings = get_settings()
    _seed(session_factory)
    result = backup_service.create_backup(settings, reason="no-key")

    monkeypatch.setattr(settings, "encryption_key", None)
    monkeypatch.setattr(settings, "encryption_key_file", None)

    with pytest.raises(ValidationError, match="加密密钥"):
        backup_service.verify_backup(settings, result.name)


# --------------------------------------------------------------------------- #
# 恢复：正常路径
# --------------------------------------------------------------------------- #

def test_restore_restores_database_and_config(session_factory) -> None:
    settings = get_settings()
    _seed(session_factory)
    config_store.save_config(settings, "proxies:\n  - name: n1\n")
    result = backup_service.create_backup(settings, reason="before")

    # 制造与备份不一致的现状
    _add_node(session_factory, "n2", "fp-2")
    config_store.save_config(settings, "proxies: []\n")
    assert backup_helpers.node_count(settings) == 2

    restore = backup_service.restore_backup(settings, result.name, reason="unit")

    assert restore.status == "success"
    assert restore.restored_database is True
    assert restore.restored_config is True
    assert restore.node_count == 1
    assert restore.subscription_count == 1
    assert restore.encrypted_field_count == 2
    assert restore.schema_upgraded is False
    assert restore.database_revision == get_head_revision()

    assert backup_helpers.node_count(settings) == 1
    assert backup_helpers.subscription_count(settings) == 1
    assert config_store.read_current(settings).text == "proxies:\n  - name: n1\n"

    # 备份打开：归档、还原前备份、审计记录
    assert restore.pre_restore_backup is not None
    assert (settings.backup_dir / restore.pre_restore_backup).is_file()
    names = {info.name for info in backup_service.list_backups(settings)}
    assert {result.name, restore.pre_restore_backup} <= names


def test_restore_removes_config_when_backup_has_none(session_factory) -> None:
    settings = get_settings()
    _seed(session_factory)
    result = backup_service.create_backup(settings, reason="no-config")
    config_store.save_config(settings, "proxies:\n  - name: late\n")

    restore = backup_service.restore_backup(settings, result.name)

    assert restore.status == "success"
    assert config_store.read_current(settings).exists is False


def test_restore_handles_empty_database_without_encrypted_fields() -> None:
    """空库（零条密文）是合法特殊情况，不能被当成"密钥不匹配"。"""
    settings = get_settings()
    result = backup_service.create_backup(settings, reason="empty")
    assert result.encrypted_field_count == 0

    restore = backup_service.restore_backup(settings, result.name)

    assert restore.status == "success"
    assert restore.encrypted_field_count == 0
    assert restore.node_count == 0
    assert restore.subscription_count == 0


# --------------------------------------------------------------------------- #
# 恢复：失败保护与回滚
# --------------------------------------------------------------------------- #

def test_restore_rejects_backup_encrypted_with_another_key(session_factory) -> None:
    settings = get_settings()
    _seed(session_factory)
    database = backup_service.sqlite_database_path(settings)
    assert database is not None

    other_cipher = CredentialCipher.from_key(generate_encryption_key())
    connection = sqlite3.connect(str(database))
    try:
        connection.execute(
            "UPDATE subscriptions SET url = ? WHERE id = (SELECT MIN(id) FROM subscriptions)",
            (other_cipher.encrypt_text(SECRET_URL),),
        )
        connection.commit()
    finally:
        connection.close()

    result = backup_service.create_backup(settings, reason="other-key")
    before = backup_helpers.node_count(settings)

    with pytest.raises(ValidationError, match="加密字段"):
        backup_service.restore_backup(settings, result.name)

    # 校验阶段就失败：现有数据完全没有被改动，也没有生成还原前备份
    assert backup_helpers.node_count(settings) == before
    assert len(backup_service.list_backups(settings)) == 1


def test_restore_fails_closed_on_checksum_mismatch(session_factory, tmp_path: Path) -> None:
    settings = get_settings()
    _seed(session_factory)
    result = backup_service.create_backup(settings, reason="tampered")
    archive = settings.backup_dir / result.name
    tampered = tmp_path / "tampered.tar.gz"
    backup_helpers.rewrite_archive_member(archive, tampered, "db/proxyhub.db", b"not a database")
    shutil.copy2(tampered, archive)

    before = backup_helpers.node_count(settings)
    with pytest.raises(BackupArchiveError):
        backup_service.restore_backup(settings, result.name)

    assert backup_helpers.node_count(settings) == before
    assert len(backup_service.list_backups(settings)) == 1


def test_restore_rolls_back_when_migration_revision_is_unknown(session_factory) -> None:
    settings = get_settings()
    _seed(session_factory)
    name = "proxyhub-20260101T000000Z-abcdef01.tar.gz"
    backup_helpers.build_backup_archive(
        settings.backup_dir / name, revision="0000_unknown_revision"
    )
    before_nodes = backup_helpers.node_count(settings)
    before_config = settings.resolved_config_dir / "mihomo.yaml"
    config_store.save_config(settings, "proxies:\n  - name: keep\n")

    with pytest.raises(ValidationError, match="迁移版本"):
        backup_service.restore_backup(settings, name)

    # 文件已经换过一次，但回滚把数据库与配置都搬回来了
    assert backup_helpers.node_count(settings) == before_nodes
    assert backup_helpers.subscription_count(settings) == 1
    assert before_config.read_text(encoding="utf-8") == "proxies:\n  - name: keep\n"


def test_restore_reports_failure_in_audit_log(session_factory, tmp_path: Path) -> None:
    settings = get_settings()
    result = backup_service.create_backup(settings, reason="fail-audit")
    archive = settings.backup_dir / result.name
    tampered = tmp_path / "t.tar.gz"
    backup_helpers.rewrite_archive_member(archive, tampered, "db/proxyhub.db", b"broken")
    shutil.copy2(tampered, archive)

    with pytest.raises(BackupArchiveError):
        backup_service.restore_backup(settings, result.name)

    records = backup_service.read_operations(settings)
    assert records[0]["operation"] == "restore"
    assert records[0]["status"] == "failed"
    assert records[0]["error"]


def test_restore_rejects_missing_backup() -> None:
    settings = get_settings()
    with pytest.raises(NotFoundError):
        backup_service.restore_backup(settings, "proxyhub-20260101T000000Z-abcdef01.tar.gz")


# --------------------------------------------------------------------------- #
# 审计日志
# --------------------------------------------------------------------------- #

def test_audit_log_survives_restore_and_stays_out_of_the_archive(session_factory) -> None:
    settings = get_settings()
    _seed(session_factory)
    result = backup_service.create_backup(settings, reason="audit")
    backup_service.verify_backup(settings, result.name)

    restore = backup_service.restore_backup(settings, result.name)

    log_path = backup_service.operations_log_path(settings)
    assert log_path.is_file()
    records = backup_service.read_operations(settings, limit=50)
    operations = [record["operation"] for record in records]
    assert operations[0] == "restore"
    assert "verify" in operations
    assert "backup" in operations

    latest = records[0]
    assert latest["status"] == "success"
    assert latest["backup_name"] == result.name
    assert latest["details"]["pre_restore_backup"] == restore.pre_restore_backup

    members = backup_helpers.read_archive_members(settings.backup_dir / result.name)
    assert backup_service.OPERATIONS_LOG_NAME not in members
    assert not any("log" in name for name in members)


def test_audit_log_is_redacted(session_factory) -> None:
    settings = get_settings()
    _seed(session_factory)
    result = backup_service.create_backup(settings, reason=f"包含地址 {SECRET_URL}")
    backup_service.restore_backup(settings, result.name, reason=f"恢复 {SECRET_URL}")

    text = backup_service.operations_log_path(settings).read_text(encoding="utf-8")

    assert SECRET_URL not in text
    assert "9f8e7d6c5b4a1" not in text
    assert SECRET_UUID not in text
    assert "<已隐藏>" in text or "***" in text


def test_read_operations_tolerates_corrupted_lines(session_factory) -> None:
    settings = get_settings()
    log_path = backup_service.operations_log_path(settings)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text('{"operation": "backup", "status": "success"}\nnot json\n\n', encoding="utf-8")

    records = backup_service.read_operations(settings)

    assert len(records) == 1
    assert records[0]["operation"] == "backup"


# --------------------------------------------------------------------------- #
# 维护模式
# --------------------------------------------------------------------------- #

def test_maintenance_gate_rejects_requests_while_active() -> None:
    assert backup_service.maintenance_active() is False
    backup_service.require_not_maintenance()  # 未进入维护模式时通过
    with backup_service.maintenance_mode():
        assert backup_service.maintenance_active() is True
        with pytest.raises(MaintenanceError):
            backup_service.require_not_maintenance()
    assert backup_service.maintenance_active() is False
    backup_service.require_not_maintenance()
def test_backup_includes_vps_encrypted_credentials(session_factory) -> None:
    settings = get_settings()
    _seed_vps(session_factory)

    result = backup_service.create_backup(settings, reason="vps-encrypted")
    assert result.encrypted_field_count == 2  # SSH 密码 + 面板密码

    verification = backup_service.verify_backup(settings, result.name)
    assert verification.encrypted_field_count == 2
    assert verification.encryption_verified is True
