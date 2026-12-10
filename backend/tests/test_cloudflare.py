"""Cloudflare A 记录管理接口测试。

所有网络调用都由 FakeCloudflare 代替；不会访问真实 Cloudflare，也不会写入真实 Token。
"""

from __future__ import annotations

import copy
import urllib.parse
from typing import Any

import pytest

FAKE_TOKEN = "fake-cloudflare-token-1234567890"
ZONE_NAME = "example.com"
ZONE_ID = "zone-example"


class FakeCloudflare:
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = [
            {
                "id": "rec-1",
                "name": "home.example.com",
                "type": "A",
                "content": "203.0.113.10",
                "proxied": False,
                "ttl": 600,
                "comment": "home",
                "created_on": "2026-01-01T00:00:00Z",
                "modified_on": "2026-01-01T00:00:00Z",
            },
            {
                "id": "rec-2",
                "name": "api.example.com",
                "type": "A",
                "content": "203.0.113.20",
                "proxied": True,
                "ttl": 1,
                "comment": None,
                "created_on": "2026-01-01T00:00:00Z",
                "modified_on": "2026-01-01T00:00:00Z",
            },
            {
                "id": "rec-3",
                "name": "www.example.com",
                "type": "A",
                "content": "203.0.113.30",
                "proxied": False,
                "ttl": 120,
                "comment": "web",
                "created_on": "2026-01-01T00:00:00Z",
                "modified_on": "2026-01-01T00:00:00Z",
            },
            {
                "id": "rec-v6",
                "name": "v6.example.com",
                "type": "AAAA",
                "content": "2001:db8::1",
                "proxied": False,
                "ttl": 600,
                "comment": None,
                "created_on": "2026-01-01T00:00:00Z",
                "modified_on": "2026-01-01T00:00:00Z",
            },
        ]
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []
        self.created_counter = 0

    def request(
        self,
        method: str,
        path: str,
        token: str,
        *,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        retries: int = 3,
    ) -> dict[str, Any]:
        assert token == FAKE_TOKEN
        self.requests.append((method, path, body))

        if method == "GET" and path == "/zones":
            assert params and params.get("name") == ZONE_NAME
            return {
                "success": True,
                "result": [{"id": ZONE_ID, "name": ZONE_NAME}],
                "result_info": {"total_pages": 1},
            }

        if method == "GET" and path == f"/zones/{ZONE_ID}/dns_records":
            record_type = (params or {}).get("type")
            pages = (params or {}).get("page", 1)
            per_page = int((params or {}).get("per_page", 100))
            selected = [
                copy.deepcopy(item)
                for item in self.records
                if record_type is None or item["type"] == record_type
            ]
            start = (int(pages) - 1) * per_page
            return {
                "success": True,
                "result": selected[start : start + per_page],
                "result_info": {"page": int(pages), "total_pages": 1},
            }

        if method == "PATCH" and path.startswith(f"/zones/{ZONE_ID}/dns_records/"):
            record_id = urllib.parse.unquote(path.rsplit("/", 1)[-1])
            for item in self.records:
                if item["id"] == record_id:
                    assert body is not None
                    item.update(body)
                    item["modified_on"] = "2026-11-03T00:00:00Z"
                    return {"success": True, "result": copy.deepcopy(item)}
            return {"success": False, "errors": [{"code": 404, "message": "record not found"}]}

        if method == "POST" and path == f"/zones/{ZONE_ID}/dns_records":
            assert body is not None
            self.created_counter += 1
            item = {
                "id": f"rec-new-{self.created_counter}",
                "name": body["name"],
                "type": "A",
                "content": body["content"],
                "proxied": bool(body.get("proxied")),
                "ttl": int(body.get("ttl") or 1),
                "comment": body.get("comment"),
                "created_on": "2026-11-04T00:00:00Z",
                "modified_on": "2026-11-04T00:00:00Z",
            }
            self.records.append(item)
            return {"success": True, "result": copy.deepcopy(item)}

        if method == "DELETE" and path.startswith(f"/zones/{ZONE_ID}/dns_records/"):
            record_id = urllib.parse.unquote(path.rsplit("/", 1)[-1])
            for index, item in enumerate(self.records):
                if item["id"] == record_id:
                    removed = self.records.pop(index)
                    return {"success": True, "result": {"id": removed["id"]}}
            return {"success": False, "errors": [{"code": 404, "message": "record not found"}]}

        return {"success": False, "errors": [{"code": 999, "message": f"unexpected {path}"}]}


@pytest.fixture
def fake_cloudflare() -> FakeCloudflare:
    return FakeCloudflare()


@pytest.fixture
def cloudflare_api(fake_cloudflare: FakeCloudflare):
    from app.api.routes.cloudflare import get_cloudflare_client
    from app.main import app

    app.dependency_overrides[get_cloudflare_client] = lambda: fake_cloudflare
    try:
        yield fake_cloudflare
    finally:
        app.dependency_overrides.pop(get_cloudflare_client, None)


def save_and_verify(client, zone_name: str = ZONE_NAME) -> None:
    saved = client.put(
        "/api/cloudflare/connection",
        json={"api_token": FAKE_TOKEN, "zone_name": zone_name},
    )
    assert saved.status_code == 200, saved.text
    verified = client.post("/api/cloudflare/connection/verify")
    assert verified.status_code == 200, verified.text


def test_cloudflare_requires_admin(anonymous_client) -> None:
    response = anonymous_client.get("/api/cloudflare/connection")
    assert response.status_code == 401


def test_token_is_encrypted_and_never_returned(client, engine) -> None:
    response = client.put(
        "/api/cloudflare/connection",
        json={"api_token": FAKE_TOKEN, "zone_name": ZONE_NAME},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["token_configured"] is True
    assert payload["zone_name"] == ZONE_NAME
    assert "api_token" not in payload
    assert FAKE_TOKEN not in response.text

    with engine.connect() as connection:
        raw = connection.exec_driver_sql(
            "SELECT api_token FROM cloudflare_connections WHERE id = 1"
        ).scalar_one()
    assert isinstance(raw, str)
    assert raw.startswith("enc:v1:")
    assert FAKE_TOKEN not in raw


def test_verify_and_list_only_a_records(client, cloudflare_api: FakeCloudflare) -> None:
    save_and_verify(client)
    status = client.get("/api/cloudflare/connection")
    assert status.json()["zone_id"] == ZONE_ID
    assert status.json()["verified_at"] is not None

    response = client.get("/api/cloudflare/records", params={"page": 1, "page_size": 20})
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["meta"]["total"] == 3
    assert {item["id"] for item in payload["items"]} == {"rec-1", "rec-2", "rec-3"}
    assert all(item["type"] == "A" for item in payload["items"])


def test_record_filters_and_pagination(client, cloudflare_api: FakeCloudflare) -> None:
    save_and_verify(client)
    response = client.get(
        "/api/cloudflare/records", params={"name": "api", "proxied": "true"}
    )
    assert response.status_code == 200, response.text
    items = response.json()["items"]
    assert [item["id"] for item in items] == ["rec-2"]

    paged = client.get(
        "/api/cloudflare/records", params={"page": 2, "page_size": 2}
    ).json()
    assert paged["meta"]["total"] == 3
    assert paged["meta"]["total_pages"] == 2
    assert len(paged["items"]) == 1


def test_preview_and_apply_updates_record(
    client, cloudflare_api: FakeCloudflare, fake_cloudflare: FakeCloudflare
) -> None:
    save_and_verify(client)
    body = {
        "record_ids": ["rec-1"],
        "changes": {"content": "198.51.100.7", "ttl": 120, "comment": "changed"},
    }
    preview = client.post("/api/cloudflare/records/preview", json=body)
    assert preview.status_code == 200, preview.text
    preview_payload = preview.json()
    assert preview_payload["changed_count"] == 1
    assert preview_payload["items"][0]["content_after"] == "198.51.100.7"
    assert "content" in preview_payload["items"][0]["changes"]

    token = preview_payload["preview_token"]
    unconfirmed = client.post(
        "/api/cloudflare/records/apply",
        json={**body, "preview_token": token, "confirm": False},
    )
    assert unconfirmed.status_code == 422

    applied = client.post(
        "/api/cloudflare/records/apply",
        json={**body, "preview_token": token, "confirm": True},
    )
    assert applied.status_code == 200, applied.text
    result = applied.json()
    assert result["status"] == "success"
    assert result["applied_count"] == 1
    assert fake_cloudflare.records[0]["content"] == "198.51.100.7"
    assert fake_cloudflare.records[0]["ttl"] == 120
    assert fake_cloudflare.records[0]["comment"] == "changed"

    operations = client.get("/api/cloudflare/operations").json()["items"]
    assert operations[0]["status"] == "success"
    assert operations[0]["success_count"] == 1


def test_preview_rejects_non_auto_ttl_for_proxied(client, cloudflare_api) -> None:
    save_and_verify(client)
    response = client.post(
        "/api/cloudflare/records/preview",
        json={
            "record_ids": ["rec-1"],
            "changes": {"proxied": True, "ttl": 600},
        },
    )
    assert response.status_code == 422
    assert "TTL 必须为 1" in response.json()["detail"]


def test_preview_token_detects_changed_records(
    client, cloudflare_api: FakeCloudflare, fake_cloudflare: FakeCloudflare
) -> None:
    save_and_verify(client)
    body = {"record_ids": ["rec-1"], "changes": {"content": "198.51.100.8"}}
    preview = client.post("/api/cloudflare/records/preview", json=body).json()
    fake_cloudflare.records[0]["content"] = "198.51.100.99"

    applied = client.post(
        "/api/cloudflare/records/apply",
        json={**body, "preview_token": preview["preview_token"], "confirm": True},
    )
    assert applied.status_code == 409
    assert "重新预览" in applied.json()["detail"]


def test_preview_reports_unchanged(client, cloudflare_api) -> None:
    save_and_verify(client)
    response = client.post(
        "/api/cloudflare/records/preview",
        json={"record_ids": ["rec-1"], "changes": {"content": "203.0.113.10"}},
    )
    assert response.status_code == 422
    assert "没有需要修改" in response.json()["detail"]


def test_create_single_a_record(client, cloudflare_api: FakeCloudflare) -> None:
    save_and_verify(client)
    response = client.post(
        "/api/cloudflare/records",
        json={"name": "blog", "content": "198.51.100.42", "comment": "blog"},
    )
    assert response.status_code == 201, response.text
    payload = response.json()
    assert payload["id"] == "rec-new-1"
    assert payload["name"] == "blog.example.com"
    assert payload["content"] == "198.51.100.42"
    assert payload["ttl"] == 600
    assert payload["proxied"] is False
    assert len(cloudflare_api.records) == 5

    operations = client.get("/api/cloudflare/operations").json()["items"]
    assert operations[0]["action"] == "create"
    assert operations[0]["status"] == "success"
    assert operations[0]["details"][0]["after"]["name"] == "blog.example.com"


def test_create_proxied_record_defaults_to_auto_ttl(
    client, cloudflare_api: FakeCloudflare
) -> None:
    save_and_verify(client)
    response = client.post(
        "/api/cloudflare/records",
        json={"name": "@", "content": "198.51.100.43", "proxied": True},
    )
    assert response.status_code == 201, response.text
    payload = response.json()
    assert payload["name"] == "example.com"
    assert payload["proxied"] is True
    assert payload["ttl"] == 1


def test_create_rejects_record_outside_zone(client, cloudflare_api) -> None:
    save_and_verify(client)
    response = client.post(
        "/api/cloudflare/records",
        json={"name": "home.example.net", "content": "198.51.100.44"},
    )
    assert response.status_code == 422
    assert "必须位于 Zone" in response.json()["detail"]


def test_connection_requires_zone_when_no_default_is_configured(client) -> None:
    response = client.put("/api/cloudflare/connection", json={"api_token": FAKE_TOKEN})
    assert response.status_code == 422
    assert "Zone" in response.json()["detail"]


def test_zone_can_be_changed_with_token_rotation(client, cloudflare_api: FakeCloudflare) -> None:
    save_and_verify(client)
    saved = client.put(
        "/api/cloudflare/connection",
        json={"api_token": FAKE_TOKEN, "zone_name": "Example.COM."},
    )
    assert saved.status_code == 200, saved.text
    assert saved.json()["zone_name"] == ZONE_NAME
    assert saved.json()["zone_id"] is None
    verified = client.post("/api/cloudflare/connection/verify")
    assert verified.status_code == 200, verified.text
    assert verified.json()["connection"]["zone_id"] == ZONE_ID


def test_delete_requires_preview_and_confirmation(
    client, cloudflare_api: FakeCloudflare
) -> None:
    save_and_verify(client)
    preview = client.post(
        "/api/cloudflare/records/delete-preview", json={"record_id": "rec-1"}
    )
    assert preview.status_code == 200, preview.text
    preview_payload = preview.json()
    assert preview_payload["record"]["name"] == "home.example.com"
    assert preview_payload["record"]["content"] == "203.0.113.10"
    token = preview_payload["preview_token"]

    unconfirmed = client.post(
        "/api/cloudflare/records/delete",
        json={"record_id": "rec-1", "preview_token": token, "confirm": False},
    )
    assert unconfirmed.status_code == 422

    stale = client.post(
        "/api/cloudflare/records/delete",
        json={"record_id": "rec-1", "preview_token": "0" * 64, "confirm": True},
    )
    assert stale.status_code == 409

    deleted = client.post(
        "/api/cloudflare/records/delete",
        json={"record_id": "rec-1", "preview_token": token, "confirm": True},
    )
    assert deleted.status_code == 200, deleted.text
    assert deleted.json()["record_name"] == "home.example.com"
    assert all(item["id"] != "rec-1" for item in cloudflare_api.records)

    operations = client.get("/api/cloudflare/operations").json()["items"]
    assert operations[0]["action"] == "delete"
    assert operations[0]["status"] == "success"
    assert operations[0]["details"][0]["before"]["content"] == "203.0.113.10"

    records = client.get("/api/cloudflare/records").json()
    assert records["meta"]["total"] == 2


def test_delete_missing_record_returns_404(client, cloudflare_api) -> None:
    save_and_verify(client)
    response = client.post(
        "/api/cloudflare/records/delete-preview", json={"record_id": "missing"}
    )
    assert response.status_code == 404


def test_delete_connection_clears_token(client, cloudflare_api) -> None:
    save_and_verify(client)
    response = client.delete("/api/cloudflare/connection")
    assert response.status_code == 200
    assert response.json()["deleted"] is True

    status = client.get("/api/cloudflare/connection").json()
    assert status["token_configured"] is False
    assert status["zone_id"] is None

    records = client.get("/api/cloudflare/records")
    assert records.status_code == 422
    assert "请先配置" in records.json()["detail"]
