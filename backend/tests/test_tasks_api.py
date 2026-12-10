"""任务日志与自动刷新设置接口测试。

覆盖：认证边界、手动刷新写入任务日志、筛选与分页、概览、
调度器状态、清理接口，以及"任务日志中不出现敏感信息"。
"""

from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.models.mixins import utcnow
from app.models.subscription import Subscription
from app.models.task_run import TaskRun
from app.services.subscription_fetcher import FetchError

UUID_A = "11111111-1111-4111-8111-111111111111"
CONTENT = f"vless://{UUID_A}@node-a.example.com:443?security=tls#A节点"

TOKEN = "task-log-token-8f2c1d4e5a6b7c8d"
SUBSCRIPTION_URL = f"https://sub.example.com/api/v1/client/subscribe?token={TOKEN}"


def create_subscription(client: TestClient, name: str = "任务接口机场") -> int:
    response = client.post("/api/subscriptions", json={"name": name, "url": SUBSCRIPTION_URL})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def test_task_endpoints_require_authentication(anonymous_client: TestClient) -> None:
    assert anonymous_client.get("/api/tasks").status_code == 401
    assert anonymous_client.get("/api/tasks/summary").status_code == 401
    assert anonymous_client.get("/api/tasks/scheduler").status_code == 401
    assert anonymous_client.post("/api/tasks/cleanup").status_code == 401
    assert anonymous_client.get("/api/tasks/1").status_code == 401
    assert (
        anonymous_client.patch(
            "/api/subscriptions/1/schedule", json={"auto_refresh_enabled": True}
        ).status_code
        == 401
    )


def test_manual_refresh_creates_task_log(client: TestClient, fetcher_stub) -> None:
    subscription_id = create_subscription(client)
    fetcher_stub.queue_content(CONTENT)

    response = client.post(f"/api/subscriptions/{subscription_id}/refresh")
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "success"

    listing = client.get("/api/tasks").json()
    assert listing["meta"]["total"] == 1
    item = listing["items"][0]
    assert item["trigger"] == "manual"
    assert item["status"] == "success"
    assert item["subscription_id"] == subscription_id
    assert item["added"] == 1
    assert item["node_count"] == 1

    detail = client.get(f"/api/tasks/{item['id']}")
    assert detail.status_code == 200
    assert detail.json()["id"] == item["id"]

    assert client.get("/api/tasks/424242").status_code == 404


def test_task_list_filters(client: TestClient, fetcher_stub) -> None:
    subscription_id = create_subscription(client)
    fetcher_stub.queue_content(CONTENT)
    client.post(f"/api/subscriptions/{subscription_id}/refresh")
    fetcher_stub.queue_error(FetchError("http_status", "订阅服务器返回 HTTP 500"))
    client.post(f"/api/subscriptions/{subscription_id}/refresh")

    success = client.get("/api/tasks", params={"status": "success"}).json()
    assert success["meta"]["total"] == 1

    failed = client.get("/api/tasks", params={"status": "failed"}).json()
    assert failed["meta"]["total"] == 1
    assert failed["items"][0]["error"]

    by_subscription = client.get("/api/tasks", params={"subscription_id": subscription_id}).json()
    assert by_subscription["meta"]["total"] == 2

    assert client.get("/api/tasks", params={"subscription_id": 424242}).json()["meta"]["total"] == 0
    assert client.get("/api/tasks", params={"status": "不存在"}).status_code == 422
    assert client.get("/api/tasks", params={"task_type": "不存在"}).status_code == 422


def test_task_summary(client: TestClient, fetcher_stub) -> None:
    subscription_id = create_subscription(client)
    fetcher_stub.queue_content(CONTENT)
    client.post(f"/api/subscriptions/{subscription_id}/refresh")

    summary = client.get("/api/tasks/summary").json()
    assert summary["total"] == 1
    assert summary["running"] == 0
    assert summary["by_status"]["success"] == 1
    assert summary["last_run"]["id"] == 1
    assert summary["failed_last_24h"] == 0
    assert summary["retention_days"] >= 1
    assert summary["max_rows"] >= 1


def test_scheduler_endpoint_reports_single_process_mode(client: TestClient) -> None:
    """测试环境关闭了调度线程，这里同时验证"关闭"和"单进程"两种信息都能读到。"""
    body = client.get("/api/tasks/scheduler").json()
    assert body["enabled"] is False
    assert body["running"] is False
    assert body["mode"] == "single-process"
    assert "--workers" in body["note"]


def test_schedule_endpoint_enable_disable_and_validate(client: TestClient) -> None:
    subscription_id = create_subscription(client)

    enabled = client.patch(
        f"/api/subscriptions/{subscription_id}/schedule",
        json={"auto_refresh_enabled": True, "auto_refresh_interval_minutes": 30},
    )
    assert enabled.status_code == 200, enabled.text
    body = enabled.json()
    assert body["auto_refresh_enabled"] is True
    assert body["auto_refresh_interval_minutes"] == 30
    assert body["next_refresh_at"] is not None

    disabled = client.patch(
        f"/api/subscriptions/{subscription_id}/schedule",
        json={"auto_refresh_enabled": False},
    )
    assert disabled.status_code == 200
    assert disabled.json()["auto_refresh_enabled"] is False
    assert disabled.json()["next_refresh_at"] is None

    # 重新启用时可以不重复传周期：会沿用上次保存的 30 分钟
    reenabled = client.patch(
        f"/api/subscriptions/{subscription_id}/schedule",
        json={"auto_refresh_enabled": True},
    )
    assert reenabled.status_code == 200
    assert reenabled.json()["auto_refresh_interval_minutes"] == 30

    # 从未设置过周期的订阅：启用但缺少周期 → 422
    fresh_id = create_subscription(client, "没有周期的订阅")
    assert (
        client.patch(
            f"/api/subscriptions/{fresh_id}/schedule",
            json={"auto_refresh_enabled": True},
        ).status_code
        == 422
    )
    # 周期超出允许范围（pydantic 层 ge=1）
    assert (
        client.patch(
            f"/api/subscriptions/{subscription_id}/schedule",
            json={"auto_refresh_enabled": True, "auto_refresh_interval_minutes": 0},
        ).status_code
        == 422
    )
    # 未知订阅
    assert (
        client.patch(
            "/api/subscriptions/424242/schedule",
            json={"auto_refresh_enabled": True, "auto_refresh_interval_minutes": 30},
        ).status_code
        == 404
    )


def test_disabling_subscription_clears_schedule(client: TestClient) -> None:
    subscription_id = create_subscription(client)
    client.patch(
        f"/api/subscriptions/{subscription_id}/schedule",
        json={"auto_refresh_enabled": True, "auto_refresh_interval_minutes": 30},
    )
    updated = client.patch(f"/api/subscriptions/{subscription_id}", json={"enabled": False}).json()
    assert updated["enabled"] is False
    assert updated["next_refresh_at"] is None


def test_cleanup_endpoint_removes_only_expired_history(client: TestClient, session_factory) -> None:
    with session_factory() as db:
        db.add(
            TaskRun(
                task_type="subscription_refresh",
                subscription_name="历史",
                trigger="scheduled",
                status="success",
                started_at=utcnow() - timedelta(days=90),
                finished_at=utcnow() - timedelta(days=90),
            )
        )
        db.commit()

    before = client.get("/api/tasks").json()["meta"]["total"]
    assert before == 1

    body = client.post("/api/tasks/cleanup").json()
    assert body["removed"] == 1
    assert body["keep"] == 0
    assert client.get("/api/tasks").json()["meta"]["total"] == 0


def test_task_log_does_not_leak_credentials(client: TestClient, fetcher_stub, session_factory) -> None:
    subscription_id = create_subscription(client)
    # 抓取失败信息里故意带上完整订阅地址（含令牌）
    fetcher_stub.queue_error(FetchError("http_status", f"订阅服务器返回 HTTP 500（{SUBSCRIPTION_URL}）"))
    client.post(f"/api/subscriptions/{subscription_id}/refresh")

    raw = client.get("/api/tasks").text
    assert TOKEN not in raw
    assert SUBSCRIPTION_URL not in raw
    assert UUID_A not in raw

    with session_factory() as db:
        record = db.scalars(select(TaskRun)).one()
        assert record.error is not None and TOKEN not in record.error
        # 任务日志只保存名称快照，不保存订阅地址
        assert not hasattr(record, "url")
        assert db.get(Subscription, subscription_id) is not None