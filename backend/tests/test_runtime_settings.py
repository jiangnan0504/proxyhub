"""DoH 运行期设置：即时生效、持久化与校验。"""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_doh_settings_round_trip_and_immediate_effect(client: TestClient) -> None:
    initial = client.get("/api/system/dns")
    assert initial.status_code == 200
    before = initial.json()
    assert before["source"] == "environment"

    saved = client.put(
        "/api/system/dns",
        json={
            "enabled": True,
            "url": "https://1.1.1.1/dns-query",
            "fallback_system_dns": False,
        },
    )
    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["enabled"] is True
    assert body["mode"] == "doh"
    assert body["url"] == "https://1.1.1.1/dns-query"
    assert body["fallback_system_dns"] is False
    assert body["source"] == "runtime"
    assert body["updated_at"] is not None

    again = client.get("/api/system/dns").json()
    assert again["mode"] == "doh"
    assert again["source"] == "runtime"

    from app.core.config import get_settings

    assert get_settings().doh_enabled is True
    assert get_settings().doh_url == "https://1.1.1.1/dns-query"


def test_doh_settings_rejects_insecure_url(client: TestClient) -> None:
    response = client.put(
        "/api/system/dns",
        json={
            "enabled": True,
            "url": "http://dns.example.com/dns-query",
            "fallback_system_dns": True,
        },
    )
    assert response.status_code == 422


def test_doh_settings_persist_across_reload(client: TestClient, session) -> None:
    from app.core.config import get_settings
    from app.services import runtime_settings

    assert client.put(
        "/api/system/dns",
        json={
            "enabled": True,
            "url": "https://9.9.9.9/dns-query",
            "fallback_system_dns": True,
        },
    ).status_code == 200

    settings = get_settings()
    settings.doh_enabled = False
    settings.doh_url = "https://223.5.5.5/dns-query"
    settings.doh_fallback_system_dns = False

    runtime_settings.load_into_settings(session, settings)
    assert settings.doh_enabled is True
    assert settings.doh_url == "https://9.9.9.9/dns-query"
    assert settings.doh_fallback_system_dns is True
