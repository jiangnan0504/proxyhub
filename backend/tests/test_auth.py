"""管理接口认证测试。

覆盖：登录成功/失败、未认证访问、口令未配置时 fail closed、
令牌伪造与过期、认证边界（公开接口不受影响）、以及凭据不泄漏到响应与日志。
"""

from __future__ import annotations

import logging
import time

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.core.security import AuthNotConfiguredError, decode_token, issue_token

# 所有必须要求认证的管理接口（方法, 路径）
PROTECTED_ENDPOINTS: list[tuple[str, str]] = [
    ("GET", "/api/nodes"),
    ("POST", "/api/nodes"),
    ("GET", "/api/nodes/1"),
    ("PATCH", "/api/nodes/1"),
    ("PATCH", "/api/nodes/1/enabled"),
    ("DELETE", "/api/nodes/1"),
    ("POST", "/api/nodes/import"),
    ("GET", "/api/subscriptions"),
    ("POST", "/api/subscriptions"),
    ("GET", "/api/subscriptions/1"),
    ("PATCH", "/api/subscriptions/1"),
    ("DELETE", "/api/subscriptions/1"),
    ("GET", "/api/subscriptions/1/url"),
    ("POST", "/api/subscriptions/1/refresh"),
    ("POST", "/api/config/preview"),
    ("POST", "/api/config/generate"),
    ("GET", "/api/config/current"),
    ("GET", "/api/config/download"),
    ("POST", "/api/config/validate"),
    ("GET", "/api/config/output-token"),
    ("POST", "/api/config/output-token/rotate"),
]

PUBLIC_ENDPOINTS: list[tuple[str, str]] = [
    ("GET", "/"),
    ("GET", "/api/health"),
]


@pytest.mark.parametrize(("method", "path"), PROTECTED_ENDPOINTS)
def test_protected_endpoints_reject_anonymous_access(
    anonymous_client: TestClient, method: str, path: str
) -> None:
    response = anonymous_client.request(method, path, json={})
    assert response.status_code == 401, f"{method} {path} → {response.status_code}"
    body = response.json()
    assert body["code"] == "unauthorized"
    assert response.headers.get("WWW-Authenticate") == "Bearer"


@pytest.mark.parametrize(("method", "path"), PUBLIC_ENDPOINTS)
def test_public_endpoints_do_not_require_auth(
    anonymous_client: TestClient, method: str, path: str
) -> None:
    response = anonymous_client.request(method, path)
    assert response.status_code == 200


def test_login_success_returns_usable_token(
    anonymous_client: TestClient, admin_password: str
) -> None:
    response = anonymous_client.post("/api/auth/login", json={"password": admin_password})
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] > 0
    assert body["expires_at"] > int(time.time())

    headers = {"Authorization": f"Bearer {body['token']}"}
    assert anonymous_client.get("/api/nodes", headers=headers).status_code == 200
    session = anonymous_client.get("/api/auth/session", headers=headers)
    assert session.status_code == 200
    assert session.json()["authenticated"] is True


def test_login_failure_is_generic_and_does_not_echo_password(
    anonymous_client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    wrong = "wrong-password-9f8e7d6c"
    with caplog.at_level(logging.DEBUG):
        response = anonymous_client.post("/api/auth/login", json={"password": wrong})

    assert response.status_code == 401
    assert response.json()["code"] == "unauthorized"
    assert wrong not in response.text
    # 明文口令不得进入日志
    assert wrong not in caplog.text


def test_login_with_correct_password_does_not_log_the_password(
    anonymous_client: TestClient, caplog: pytest.LogCaptureFixture, admin_password: str
) -> None:
    with caplog.at_level(logging.DEBUG):
        response = anonymous_client.post("/api/auth/login", json={"password": admin_password})

    assert response.status_code == 200
    assert admin_password not in caplog.text
    # 令牌本身也不应被记录
    assert response.json()["token"] not in caplog.text


@pytest.mark.parametrize(
    "authorization",
    [
        "",
        "Bearer",
        "Bearer ",
        "Basic dXNlcjpwYXNz",
        "Token abc",
        "Bearer not-a-real-token",
        "Bearer ph1.aaa.bbb",
    ],
)
def test_malformed_or_unknown_credentials_are_rejected(
    anonymous_client: TestClient, authorization: str
) -> None:
    headers = {"Authorization": authorization} if authorization else {}
    response = anonymous_client.get("/api/nodes", headers=headers)
    assert response.status_code == 401


def test_token_signed_with_another_key_is_rejected(anonymous_client: TestClient) -> None:
    settings = get_settings()
    other = settings.model_copy(update={"secret_key": "a-completely-different-key"})
    forged, _ = issue_token(other)

    response = anonymous_client.get("/api/nodes", headers={"Authorization": f"Bearer {forged}"})
    assert response.status_code == 401


def test_tampered_token_payload_is_rejected(anonymous_client: TestClient) -> None:
    settings = get_settings()
    token, _ = issue_token(settings)
    prefix, body, signature = token.split(".")
    tampered = f"{prefix}.{body[:-2]}XY.{signature}"

    assert decode_token(settings, tampered) is None
    response = anonymous_client.get("/api/nodes", headers={"Authorization": f"Bearer {tampered}"})
    assert response.status_code == 401


def test_expired_token_is_rejected() -> None:
    settings = get_settings()
    token, claims = issue_token(settings, now=1_000_000)
    assert decode_token(settings, token, now=claims.expires_at - 1) is not None
    assert decode_token(settings, token, now=claims.expires_at) is None


def test_management_api_is_unavailable_without_password(anonymous_client: TestClient) -> None:
    """未配置 PROXYHUB_ADMIN_PASSWORD 时必须拒绝，而不是放行。"""
    from app.main import app

    disabled = get_settings().model_copy(update={"admin_password": None, "secret_key": None})
    app.dependency_overrides[get_settings] = lambda: disabled
    try:
        response = anonymous_client.get("/api/nodes")
        assert response.status_code == 503
        assert response.json()["code"] == "auth_not_configured"

        login = anonymous_client.post("/api/auth/login", json={"password": "anything"})
        assert login.status_code == 503

        # 健康检查仍然可用，便于运维确认进程存活
        assert anonymous_client.get("/api/health").status_code == 200
    finally:
        app.dependency_overrides.pop(get_settings, None)


def test_issue_token_raises_when_password_not_configured() -> None:
    # 显式传入的初始化参数优先级高于环境变量，因此这里确实是"未配置"状态
    disabled = Settings(admin_password=None, secret_key=None)
    with pytest.raises(AuthNotConfiguredError):
        issue_token(disabled)


def test_config_subscription_endpoint_is_not_admin_protected(anonymous_client: TestClient) -> None:
    """公开订阅输出接口不使用管理员认证，但令牌错误时必须拒绝。"""
    response = anonymous_client.get("/api/config/sub/definitely-wrong-token")
    assert response.status_code == 404
    assert response.json()["code"] == "not_found"