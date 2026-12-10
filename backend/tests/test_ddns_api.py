"""DDNS 管理接口测试（第四阶段 D）。

同步使用的是手工地址，因此不会触发任何网络探测；provider 是本地 mock。
"""

from __future__ import annotations

import pytest

from app.core.config import get_settings
from app.services.ddns.mock import mock_calls, reset_mock_calls


@pytest.fixture(autouse=True)
def _reset_mock() -> None:
    reset_mock_calls()


def _payload(**overrides: object) -> dict:
    payload = {
        "name": "home",
        "provider": "mock",
        "domain": "home.example.com",
        "record_type": "A",
        "ttl": 600,
        "enabled": True,
        "ip_source": "manual",
        "manual_ip": "203.0.113.10",
        "auto_sync_enabled": False,
    }
    payload.update(overrides)
    return payload


def test_all_ddns_endpoints_require_admin(anonymous_client) -> None:
    for method, path in [
        ("get", "/api/ddns"),
        ("get", "/api/ddns/providers"),
        ("post", "/api/ddns"),
        ("get", "/api/ddns/1"),
        ("patch", "/api/ddns/1"),
        ("patch", "/api/ddns/1/schedule"),
        ("post", "/api/ddns/1/sync"),
        ("delete", "/api/ddns/1"),
    ]:
        response = getattr(anonymous_client, method)(path)
        assert response.status_code == 401, (method, path, response.status_code)


def test_providers_endpoint_describes_mock(client) -> None:
    response = client.get("/api/ddns/providers")
    assert response.status_code == 200
    payload = response.json()
    assert [item["slug"] for item in payload["items"]] == ["mock"]
    assert payload["items"][0]["real_network"] is False
    assert payload["items"][0]["record_types"] == ["A"]
    assert "mock" in payload["note"]


def test_create_read_list_update_delete(client) -> None:
    created = client.post("/api/ddns", json=_payload())
    assert created.status_code == 201, created.text
    record = created.json()
    record_id = record["id"]
    assert record["provider_display_name"]
    assert record["last_status"] == "never"

    listing = client.get("/api/ddns")
    assert listing.status_code == 200
    assert listing.json()["meta"]["total"] == 1

    detail = client.get(f"/api/ddns/{record_id}")
    assert detail.status_code == 200

    updated = client.patch(f"/api/ddns/{record_id}", json={"name": "renamed"})
    assert updated.status_code == 200
    assert updated.json()["name"] == "renamed"
    assert updated.json()["domain"] == "home.example.com"

    deleted = client.delete(f"/api/ddns/{record_id}")
    assert deleted.status_code == 200
    assert deleted.json()["record_id"] == record_id
    assert client.get(f"/api/ddns/{record_id}").status_code == 404


def test_response_never_leaks_probe_url_or_provider_config(client) -> None:
    created = client.post(
        "/api/ddns",
        json=_payload(
            ip_source="probe",
            manual_ip=None,
            probe_url="https://ip.example.com/secret-token-abc",
            provider_config={"api_token": "super-secret-token"},
        ),
    )
    assert created.status_code == 201, created.text
    body = created.text
    assert "secret-token-abc" not in body
    assert "super-secret-token" not in body

    record = created.json()
    assert record["probe_url_masked"].endswith("/***")
    assert record["provider_config_keys"] == ["api_token"]
    assert record["manual_ip"] is None

    listing = client.get("/api/ddns")
    assert "secret-token-abc" not in listing.text
    assert "super-secret-token" not in listing.text


def test_sync_endpoint_updates_record_and_returns_result(client) -> None:
    record = client.post("/api/ddns", json=_payload()).json()

    response = client.post(f"/api/ddns/{record['id']}/sync")
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["status"] == "success"
    assert result["ip"] == "203.0.113.10"
    assert result["updated"] is True
    assert len(mock_calls()) == 1

    detail = client.get(f"/api/ddns/{record['id']}").json()
    assert detail["last_ip"] == "203.0.113.10"
    assert detail["last_status"] == "success"

    again = client.post(f"/api/ddns/{record['id']}/sync")
    assert again.json()["status"] == "unchanged"
    assert len(mock_calls()) == 1


def test_sync_force_accepts_body(client) -> None:
    record = client.post("/api/ddns", json=_payload()).json()
    client.post(f"/api/ddns/{record['id']}/sync")
    forced = client.post(f"/api/ddns/{record['id']}/sync", json={"force": True})
    assert forced.json()["status"] == "success"
    assert len(mock_calls()) == 2


def test_schedule_endpoint(client) -> None:
    record = client.post("/api/ddns", json=_payload()).json()
    response = client.patch(
        f"/api/ddns/{record['id']}/schedule",
        json={"auto_sync_enabled": True, "sync_interval_minutes": 60},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["auto_sync_enabled"] is True
    assert body["sync_interval_minutes"] == 60
    assert body["next_sync_at"] is not None

    disabled = client.patch(
        f"/api/ddns/{record['id']}/schedule", json={"auto_sync_enabled": False}
    )
    assert disabled.json()["next_sync_at"] is None


def test_create_and_update_support_schedule_fields(client) -> None:
    created = client.post(
        "/api/ddns",
        json=_payload(auto_sync_enabled=True, sync_interval_minutes=30),
    )
    assert created.status_code == 201, created.text
    record = created.json()
    assert record["auto_sync_enabled"] is True
    assert record["sync_interval_minutes"] == 30
    assert record["next_sync_at"] is not None

    updated = client.patch(
        f"/api/ddns/{record['id']}",
        json={"auto_sync_enabled": False},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["auto_sync_enabled"] is False
    assert updated.json()["next_sync_at"] is None

def test_schedule_requires_interval_when_enabled(client) -> None:
    record = client.post("/api/ddns", json=_payload()).json()
    response = client.patch(
        f"/api/ddns/{record['id']}/schedule", json={"auto_sync_enabled": True}
    )
    assert response.status_code == 422


@pytest.mark.parametrize(
    "payload",
    [
        _payload(record_type="AAAA"),
        _payload(manual_ip="2001:db8::1"),
        _payload(provider="cloudflare"),
        _payload(domain="https://home.example.com"),
        _payload(ttl=1),
        _payload(ip_source="probe", manual_ip=None, probe_url="ftp://ip.example.com/ip"),
        _payload(ip_source="probe", manual_ip=None, probe_url=""),
    ],
)
def test_invalid_payloads_are_rejected(client, payload: dict) -> None:
    response = client.post("/api/ddns", json=payload)
    assert response.status_code == 422, response.text


def test_duplicate_domain_is_rejected(client) -> None:
    assert client.post("/api/ddns", json=_payload()).status_code == 201
    duplicate = client.post("/api/ddns", json=_payload(name="another"))
    assert duplicate.status_code == 422
    assert "已存在" in duplicate.text


def test_unknown_record_returns_404(client) -> None:
    assert client.get("/api/ddns/9999").status_code == 404
    assert client.delete("/api/ddns/9999").status_code == 404
    assert client.post("/api/ddns/9999/sync").status_code == 404


def test_non_integer_id_is_rejected(client) -> None:
    assert client.get("/api/ddns/not-a-number").status_code == 422


def test_page_size_limit_is_enforced(client) -> None:
    settings = get_settings()
    response = client.get(f"/api/ddns?page_size={settings.max_page_size + 1}")
    assert response.status_code == 422