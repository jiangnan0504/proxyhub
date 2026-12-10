"""备份与恢复接口测试（第四阶段 C）。

覆盖认证边界、列表/创建/校验/下载/删除/恢复/清理、确认参数、
维护模式下管理接口返回 503，以及公开健康检查不受维护模式影响。

不访问网络、不接触真实数据。
"""

from __future__ import annotations

import pytest

import backup_helpers
from app.core.config import get_settings
from app.db.alembic_utils import get_head_revision
from app.services import backup_archive, backup_service

API = "/api/backups"


@pytest.fixture(autouse=True)
def clean_backup_state():
    settings = get_settings()
    backup_helpers.reset_backup_state(settings)
    yield
    backup_helpers.reset_backup_state(settings)


def _seed(session_factory, *, url: str = "https://sub.example.com/9f8e7d6c5b4a1") -> None:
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
                params={"uuid": "11111111-2222-3333-4444-555555555555"},
                fingerprint="fp-1",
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


SAMPLE = "proxyhub-20260101T000000Z-abcdef01.tar.gz"


def test_all_backup_endpoints_require_admin(anonymous_client) -> None:
    assert anonymous_client.get(API).status_code == 401
    assert anonymous_client.post(API).status_code == 401
    assert anonymous_client.post(f"{API}/prune").status_code == 401
    assert anonymous_client.get(f"{API}/operations").status_code == 401
    assert anonymous_client.get(f"{API}/{SAMPLE}/download").status_code == 401
    assert anonymous_client.post(f"{API}/{SAMPLE}/verify").status_code == 401
    assert anonymous_client.post(f"{API}/{SAMPLE}/restore", json={"confirm": True}).status_code == 401
    assert anonymous_client.delete(f"{API}/{SAMPLE}").status_code == 401


def test_health_endpoint_is_not_part_of_the_admin_group(anonymous_client) -> None:
    response = anonymous_client.get("/api/health")
    assert response.status_code in (200, 503)
    assert response.json().get("code") != "maintenance_in_progress"


def test_backup_flow_through_api(client, session_factory) -> None:
    settings = get_settings()
    _seed(session_factory)

    listing = client.get(API)
    assert listing.status_code == 200
    assert listing.json()["items"] == []
    assert listing.json()["pre_restore_backup"] is True
    assert "敏感" in listing.json()["sensitivity_note"]

    created = client.post(API)
    assert created.status_code == 200, created.text
    payload = created.json()
    name = payload["name"]
    assert backup_archive.is_backup_archive_name(name)
    assert payload["node_count"] == 1
    assert payload["subscription_count"] == 1
    assert payload["database_revision"] == get_head_revision()
    assert "敏感" in payload["sensitivity"]

    items = client.get(API).json()["items"]
    assert [item["name"] for item in items] == [name]
    assert items[0]["manifest_present"] is True

    verified = client.post(f"{API}/{name}/verify")
    assert verified.status_code == 200
    assert verified.json()["valid"] is True
    assert verified.json()["encryption_verified"] is True

    download = client.get(f"{API}/{name}/download")
    assert download.status_code == 200
    assert download.headers["content-type"] == "application/gzip"
    assert download.headers["x-proxyhub-sensitive"] == "true"
    assert download.headers["cache-control"] == "no-store"
    assert download.content[:2] == b"\x1f\x8b"

    deleted = client.delete(f"{API}/{name}")
    assert deleted.status_code == 200
    assert deleted.json()["name"] == name
    assert not (settings.backup_dir / name).exists()
    assert client.get(API).json()["items"] == []


def test_restore_requires_explicit_confirmation(client, session_factory) -> None:
    _seed(session_factory)
    name = client.post(API).json()["name"]

    response = client.post(f"{API}/{name}/restore", json={"confirm": False})

    assert response.status_code == 422
    assert "确认" in response.json()["detail"]


def test_restore_endpoint_restores_database(client, session_factory) -> None:
    settings = get_settings()
    _seed(session_factory)
    name = client.post(API).json()["name"]
    _add_node(session_factory, "n9", "fp-9")
    assert backup_helpers.node_count(settings) == 2

    response = client.post(
        f"{API}/{name}/restore", json={"confirm": True, "reason": "接口测试"}
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "success"
    assert body["node_count"] == 1
    assert body["subscription_count"] == 1
    assert body["pre_restore_backup"]
    assert backup_helpers.node_count(settings) == 1


def test_restore_can_skip_pre_restore_backup(client, session_factory) -> None:
    _seed(session_factory)
    name = client.post(API).json()["name"]

    response = client.post(
        f"{API}/{name}/restore", json={"confirm": True, "pre_restore_backup": False}
    )

    assert response.status_code == 200, response.text
    assert response.json()["pre_restore_backup"] is None


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("not-a-backup.tar.gz", 422),
        ("notes.txt", 422),
        (SAMPLE, 404),
    ],
)
def test_restore_rejects_bad_names(client, name: str, expected: int) -> None:
    response = client.post(f"{API}/{name}/restore", json={"confirm": True})
    assert response.status_code == expected


def test_restore_rejects_path_traversal_attempt(client) -> None:
    """URL 里的 ../ 不能被当成"备份目录里的文件"来使用。"""
    response = client.post(f"{API}/..%2Fescape.tar.gz/restore", json={"confirm": True})
    assert response.status_code != 200
    assert response.status_code in (404, 422)


def test_download_rejects_bad_name(client) -> None:
    assert client.get(f"{API}/notes.txt/download").status_code == 422
    assert client.get(f"{API}/{SAMPLE}/download").status_code == 404


def test_verify_rejects_bad_name(client) -> None:
    assert client.post(f"{API}/notes.txt/verify").status_code == 422
    assert client.post(f"{API}/{SAMPLE}/verify").status_code == 404


def test_delete_rejects_bad_name(client) -> None:
    assert client.delete(f"{API}/notes.txt").status_code == 422
    assert client.delete(f"{API}/{SAMPLE}").status_code == 404


def test_operations_endpoint_returns_audit_records(client, session_factory) -> None:
    _seed(session_factory)
    name = client.post(API).json()["name"]
    client.post(f"{API}/{name}/verify")

    response = client.get(f"{API}/operations?limit=10")

    assert response.status_code == 200
    body = response.json()
    assert body["log_name"] == backup_service.OPERATIONS_LOG_NAME
    assert body["limit"] == 10
    assert [item["operation"] for item in body["items"]][:2] == ["verify", "backup"]
    assert body["items"][0]["backup_name"] == name


def test_operations_limit_is_validated(client) -> None:
    assert client.get(f"{API}/operations?limit=0").status_code == 422
    assert client.get(f"{API}/operations?limit=99999").status_code == 422


def test_prune_endpoint_uses_retention_setting(client, monkeypatch) -> None:
    settings = get_settings()
    monkeypatch.setattr(settings, "backup_retention_count", 2)
    settings.ensure_directories()
    names = [f"proxyhub-2026010{index}T000000Z-eeeeeee{index}.tar.gz" for index in range(1, 5)]
    for name in names:
        (settings.backup_dir / name).write_bytes(b"x")

    response = client.post(f"{API}/prune")

    assert response.status_code == 200
    body = response.json()
    assert body["retention_count"] == 2
    assert set(body["removed"]) == set(names[:2])
    assert sorted(body["kept"]) == sorted(names[2:])


def test_maintenance_mode_blocks_admin_api(client, session_factory) -> None:
    _seed(session_factory)
    name = client.post(API).json()["name"]

    with backup_service.maintenance_mode():
        blocked = client.get(API)
        assert blocked.status_code == 503
        assert blocked.json()["code"] == "maintenance_in_progress"
        assert client.post(f"{API}/{name}/verify").status_code == 503
        assert client.post(f"{API}/{name}/restore", json={"confirm": True}).status_code == 503
        # 公开接口不经过维护闸门
        health = client.get("/api/health")
        assert health.json().get("code") != "maintenance_in_progress"

    assert client.get(API).status_code == 200


def test_no_backup_response_leaks_credentials(client, session_factory) -> None:
    secret_url = "https://sub.example.com/9f8e7d6c5b4a1"
    _seed(session_factory, url=secret_url)
    name = client.post(API).json()["name"]
    client.post(f"{API}/{name}/verify")

    bodies = [
        client.get(API).text,
        client.get(f"{API}/operations?limit=20").text,
        client.post(f"{API}/{name}/verify").text,
    ]

    for body in bodies:
        assert secret_url not in body
        assert "9f8e7d6c5b4a1" not in body
        assert "11111111-2222-3333-4444-555555555555" not in body
