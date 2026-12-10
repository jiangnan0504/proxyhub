"""本机 Clash 实测上报的接口测试。"""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.services.probe_reports import probe_reports

REPORT_TOKEN = "test-clash-report-token"


def _create_node(client: TestClient) -> int:
    response = client.post(
        "/api/nodes",
        json={
            "name": "hy2-node",
            "protocol": "hysteria2",
            "server": "node.example.com",
            "port": 31477,
            "params": {"password": "secret", "sni": "node.example.com", "alpn": "h3"},
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def test_report_requires_configured_token(anonymous_client: TestClient, settings) -> None:
    from app.core.config import get_settings

    disabled = settings.model_copy(update={"clash_report_token": None})
    anonymous_client.app.dependency_overrides[get_settings] = lambda: disabled
    try:
        response = anonymous_client.post(
            "/api/nodes/connectivity/report",
            json={"source": "clash", "results": [{"node_id": 1, "available": True}]},
        )
        assert response.status_code == 503
        assert response.json()["code"] == "report_not_configured"
    finally:
        anonymous_client.app.dependency_overrides.pop(get_settings, None)


def test_report_rejects_invalid_token(anonymous_client: TestClient) -> None:
    response = anonymous_client.get(
        "/api/nodes/probe-targets",
        headers={"X-ProxyHub-Report-Token": "wrong-token"},
    )
    assert response.status_code == 401


def test_report_updates_latest_and_is_preferred(client: TestClient, anonymous_client: TestClient) -> None:
    node_id = _create_node(client)
    headers = {"X-ProxyHub-Report-Token": REPORT_TOKEN}

    targets = anonymous_client.get("/api/nodes/probe-targets", headers=headers)
    assert targets.status_code == 200
    assert targets.json()["items"] == [{"id": node_id, "name": "hy2-node"}]

    report = anonymous_client.post(
        "/api/nodes/connectivity/report",
        headers=headers,
        json={
            "source": "clash",
            "results": [
                {"node_id": node_id, "available": True, "latency_ms": 42, "status": "available"}
            ],
        },
    )
    assert report.status_code == 200, report.text
    assert report.json()["accepted"] == 1
    assert report.json()["ignored"] == 0

    latest = client.get("/api/nodes/connectivity/latest")
    assert latest.status_code == 200
    item = latest.json()["results"][0]
    assert item["node_id"] == node_id
    assert item["latency_ms"] == 42
    assert item["source"] == "clash"
    assert item["method"] == "clash"
    assert item["available"] is True

    tested = client.post("/api/nodes/connectivity", json={"node_ids": [node_id]})
    assert tested.status_code == 200
    merged = tested.json()["results"][0]
    assert merged["source"] == "clash"
    assert merged["latency_ms"] == 42


def test_report_ignores_unknown_node_ids(client: TestClient, anonymous_client: TestClient) -> None:
    node_id = _create_node(client)
    response = anonymous_client.post(
        "/api/nodes/connectivity/report",
        headers={"X-ProxyHub-Report-Token": REPORT_TOKEN},
        json={
            "source": "clash",
            "results": [
                {"node_id": node_id, "available": True, "latency_ms": 30, "status": "available"},
                {"node_id": 999999, "available": False, "status": "error"},
            ],
        },
    )
    assert response.status_code == 200
    assert response.json()["accepted"] == 1
    assert response.json()["ignored"] == 1


def test_expired_report_is_not_returned(settings) -> None:
    from datetime import timedelta

    from app.models.mixins import utcnow
    from app.services.probe_reports import ReportedProbe

    probe_reports.clear()
    probe_reports.record(
        [
            ReportedProbe(
                node_id=1,
                available=True,
                latency_ms=10,
                status="available",
                detail=None,
                source="clash",
                checked_at=utcnow() - timedelta(seconds=settings.external_probe_ttl_seconds + 5),
            )
        ]
    )
    assert probe_reports.fresh(settings.external_probe_ttl_seconds) == {}
