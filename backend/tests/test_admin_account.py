"""数据库管理员首次注册、登录与凭据更新测试。"""

from __future__ import annotations

from fastapi.testclient import TestClient

NEW_USERNAME = "proxy-admin"
NEW_PASSWORD = "Strong-Admin-Pass-2026"


def register(anonymous_client: TestClient, bootstrap_password: str, password: str = NEW_PASSWORD):
    return anonymous_client.post(
        "/api/auth/register",
        json={
            "username": NEW_USERNAME,
            "password": password,
            "bootstrap_password": bootstrap_password,
        },
    )


def test_bootstrap_status_before_registration(anonymous_client: TestClient) -> None:
    response = anonymous_client.get("/api/auth/bootstrap")
    assert response.status_code == 200
    body = response.json()
    assert body["registration_required"] is True
    assert body["legacy_login_available"] is True
    assert body["registration_requires_bootstrap_password"] is True


def test_registration_requires_deployment_password(
    anonymous_client: TestClient, admin_password: str
) -> None:
    missing = anonymous_client.post(
        "/api/auth/register",
        json={"username": NEW_USERNAME, "password": NEW_PASSWORD},
    )
    assert missing.status_code == 422

    wrong = anonymous_client.post(
        "/api/auth/register",
        json={
            "username": NEW_USERNAME,
            "password": NEW_PASSWORD,
            "bootstrap_password": "wrong-bootstrap-password",
        },
    )
    assert wrong.status_code == 422

    created = register(anonymous_client, admin_password)
    assert created.status_code == 200, created.text
    assert created.json()["username"] == NEW_USERNAME

    status = anonymous_client.get("/api/auth/bootstrap").json()
    assert status["registration_required"] is False
    assert status["registration_requires_bootstrap_password"] is False

    second = register(anonymous_client, admin_password)
    assert second.status_code == 409


def test_registration_without_deployment_password(
    anonymous_client: TestClient, settings
) -> None:
    """全新实例未配置 PROXYHUB_ADMIN_PASSWORD 时，也应允许首次注册并签发令牌。"""
    original = settings.admin_password
    settings.admin_password = None
    try:
        status = anonymous_client.get("/api/auth/bootstrap").json()
        assert status["registration_required"] is True
        assert status["legacy_login_available"] is False
        assert status["registration_requires_bootstrap_password"] is False

        created = anonymous_client.post(
            "/api/auth/register",
            json={"username": NEW_USERNAME, "password": NEW_PASSWORD},
        )
        assert created.status_code == 200, created.text
        headers = {"Authorization": f"Bearer {created.json()['token']}"}
        assert anonymous_client.get("/api/nodes", headers=headers).status_code == 200
    finally:
        settings.admin_password = original


def test_registered_user_logs_in_and_legacy_password_stops_working(
    anonymous_client: TestClient, admin_password: str
) -> None:
    assert register(anonymous_client, admin_password).status_code == 200

    login = anonymous_client.post(
        "/api/auth/login",
        json={"username": NEW_USERNAME, "password": NEW_PASSWORD},
    )
    assert login.status_code == 200, login.text
    token = login.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert anonymous_client.get("/api/nodes", headers=headers).status_code == 200

    legacy = anonymous_client.post(
        "/api/auth/login", json={"password": admin_password}
    )
    assert legacy.status_code == 401


def test_password_is_hashed_not_plaintext(anonymous_client: TestClient, admin_password, engine) -> None:
    assert register(anonymous_client, admin_password).status_code == 200
    with engine.connect() as connection:
        row = connection.exec_driver_sql(
            "SELECT username, password_hash FROM admin_users WHERE id = 1"
        ).one()
    assert row._mapping["username"] == NEW_USERNAME
    assert row._mapping["password_hash"].startswith("scrypt$")
    assert NEW_PASSWORD not in row._mapping["password_hash"]


def test_update_credentials_invalidates_old_token(
    anonymous_client: TestClient, admin_password: str
) -> None:
    created = register(anonymous_client, admin_password)
    old_token = created.json()["token"]
    old_headers = {"Authorization": f"Bearer {old_token}"}
    assert anonymous_client.get("/api/auth/profile", headers=old_headers).status_code == 200

    updated = anonymous_client.put(
        "/api/auth/profile",
        headers=old_headers,
        json={
            "current_password": NEW_PASSWORD,
            "new_username": "renamed-admin",
            "new_password": "Even-Stronger-Pass-2026",
        },
    )
    assert updated.status_code == 200, updated.text
    body = updated.json()
    assert body["profile"]["username"] == "renamed-admin"
    assert body["profile"]["credential_version"] == 2

    # 旧令牌和旧密码都失效，新令牌与新密码可用
    assert anonymous_client.get("/api/auth/profile", headers=old_headers).status_code == 401
    old_login = anonymous_client.post(
        "/api/auth/login", json={"username": NEW_USERNAME, "password": NEW_PASSWORD}
    )
    assert old_login.status_code == 401

    new_login = anonymous_client.post(
        "/api/auth/login",
        json={"username": "renamed-admin", "password": "Even-Stronger-Pass-2026"},
    )
    assert new_login.status_code == 200
    assert anonymous_client.get(
        "/api/auth/profile",
        headers={"Authorization": f"Bearer {new_login.json()['token']}"},
    ).status_code == 200


def test_update_requires_current_password(
    anonymous_client: TestClient, admin_password: str
) -> None:
    created = register(anonymous_client, admin_password)
    response = anonymous_client.put(
        "/api/auth/profile",
        headers={"Authorization": f"Bearer {created.json()['token']}"},
        json={"current_password": "not-the-current-password", "new_password": "Another-Pass-2026"},
    )
    assert response.status_code == 422
    assert "当前密码不正确" in response.json()["detail"]
