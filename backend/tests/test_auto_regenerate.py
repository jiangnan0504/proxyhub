"""订阅刷新后自动重新生成 Mihomo 配置的测试。

所有抓取都通过测试桩完成，不访问真实机场或任何外部服务。
"""

from __future__ import annotations

from datetime import timedelta

import yaml
from sqlalchemy import func, select

from app.models.mixins import utcnow
from app.models.node import Node
from app.models.node_subscription import NodeSubscription
from app.models.subscription import Subscription
from app.models.task_run import TaskRun
from app.scheduler import SubscriptionScheduler
from app.services import config_profile, config_store
from app.services.refresh_lock import mihomo_generate_lock
from app.services.subscription_fetcher import FetchError

UUID_A = "11111111-1111-4111-8111-111111111111"
UUID_B = "22222222-2222-4222-8222-222222222222"
UUID_KCP = "33333333-3333-4333-8333-333333333333"

CONTENT = "\n".join(
    [
        f"vless://{UUID_A}@node-a.example.com:443?security=tls&type=ws&path=%2Fws#A节点",
        f"vless://{UUID_B}@node-b.example.com:8443?security=tls#B节点",
    ]
)
KCP_ONLY_CONTENT = (
    f"vless://{UUID_KCP}@node-kcp.example.com:443?security=tls&type=kcp#KCP节点"
)

SUBSCRIPTION_URL = "https://sub.example.com/api/v1/client/subscribe?token=auto-regen-test"


def create_subscription(client, name: str = "自动生成测试机场", url: str = SUBSCRIPTION_URL) -> int:
    response = client.post(
        "/api/subscriptions",
        json={"name": name, "url": url, "enabled": True},
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def enable_auto_regeneration(session_factory) -> None:
    with session_factory() as db:
        profile = config_profile.default_profile().model_copy(
            update={"auto_regenerate_on_refresh": True}
        )
        config_profile.save_profile(db, profile)


def refresh(client, subscription_id: int) -> dict:
    response = client.post(f"/api/subscriptions/{subscription_id}/refresh")
    assert response.status_code == 200, response.text
    return response.json()


def latest_run(session_factory) -> TaskRun:
    with session_factory() as db:
        run = db.scalars(select(TaskRun).order_by(TaskRun.id.desc()).limit(1)).first()
        assert run is not None
        return run


def proxy_names(settings) -> list[str]:
    stored = config_store.read_current(settings)
    assert stored.exists and stored.text is not None
    payload = yaml.safe_load(stored.text)
    return [proxy["name"] for proxy in payload["proxies"]]


def current_checksum(settings) -> str | None:
    return config_store.read_current(settings).checksum


def test_auto_regeneration_is_disabled_by_default(client, session_factory, settings, fetcher_stub) -> None:
    assert config_profile.default_profile().auto_regenerate_on_refresh is False

    subscription_id = create_subscription(client)
    fetcher_stub.queue_content(CONTENT)
    result = refresh(client, subscription_id)

    assert result["status"] == "success"
    assert config_store.read_current(settings).exists is False
    assert "配置已重新生成" not in result["message"]
    assert "配置已重新生成" not in (latest_run(session_factory).message or "")


def test_profile_api_round_trips_auto_regeneration_flag(client) -> None:
    profile = config_profile.default_profile().model_dump(mode="python")
    profile["auto_regenerate_on_refresh"] = True

    response = client.put("/api/config/profile", json=profile)

    assert response.status_code == 200, response.text
    assert response.json()["profile"]["auto_regenerate_on_refresh"] is True
    assert response.json()["defaults"]["auto_regenerate_on_refresh"] is False


def test_manual_refresh_regenerates_config_when_enabled(
    client, session_factory, settings, fetcher_stub
) -> None:
    enable_auto_regeneration(session_factory)
    subscription_id = create_subscription(client)
    fetcher_stub.queue_content(CONTENT)

    result = refresh(client, subscription_id)

    assert result["status"] == "success"
    assert "配置已重新生成：2 个节点" in result["message"]
    assert proxy_names(settings) == ["A节点", "B节点"]
    assert "配置已重新生成：2 个节点" in (latest_run(session_factory).message or "")


def test_scheduled_refresh_regenerates_config(
    client, session_factory, settings, fetcher_stub
) -> None:
    enable_auto_regeneration(session_factory)
    subscription_id = create_subscription(client)
    with session_factory() as db:
        subscription = db.get(Subscription, subscription_id)
        subscription.auto_refresh_enabled = True
        subscription.auto_refresh_interval_minutes = 60
        subscription.next_refresh_at = utcnow() - timedelta(minutes=1)
        db.commit()

    fetcher_stub.queue_content(CONTENT)
    scheduler = SubscriptionScheduler(
        settings,
        session_factory=session_factory,
        fetcher_factory=lambda: fetcher_stub,
    )
    claimed = scheduler.tick()

    assert [item.subscription_id for item in claimed] == [subscription_id]
    run = latest_run(session_factory)
    assert run.trigger == "scheduled"
    assert run.status == "success"
    assert "配置已重新生成：2 个节点" in (run.message or "")
    assert proxy_names(settings) == ["A节点", "B节点"]


def test_failed_refresh_keeps_previous_config(
    client, session_factory, settings, fetcher_stub
) -> None:
    enable_auto_regeneration(session_factory)
    subscription_id = create_subscription(client)
    fetcher_stub.queue_content(CONTENT)
    refresh(client, subscription_id)
    before = current_checksum(settings)
    assert before is not None

    fetcher_stub.queue_error(FetchError("http_status", "订阅服务器返回 HTTP 503"))
    result = refresh(client, subscription_id)

    assert result["status"] == "failed"
    assert current_checksum(settings) == before
    run = latest_run(session_factory)
    assert run.status == "failed"
    assert "未重新生成配置" in (run.message or "")
    assert "配置已重新生成" not in (run.message or "")


def test_valid_empty_refresh_keeps_previous_config(
    client, session_factory, settings, fetcher_stub
) -> None:
    enable_auto_regeneration(session_factory)
    subscription_id = create_subscription(client)
    fetcher_stub.queue_content(CONTENT)
    refresh(client, subscription_id)
    before = current_checksum(settings)
    assert before is not None

    fetcher_stub.queue_content("\n\n")
    result = refresh(client, subscription_id)

    assert result["status"] == "empty"
    assert current_checksum(settings) == before
    run = latest_run(session_factory)
    assert run.status == "empty"
    assert "未重新生成配置" in (run.message or "")


def test_partial_refresh_regenerates_with_available_nodes(
    client, session_factory, settings, fetcher_stub
) -> None:
    enable_auto_regeneration(session_factory)
    subscription_id = create_subscription(client)
    fetcher_stub.queue_content(CONTENT + "\n这不是一个节点链接")

    result = refresh(client, subscription_id)

    assert result["status"] == "partial"
    assert "配置已重新生成：2 个节点" in result["message"]
    assert proxy_names(settings) == ["A节点", "B节点"]


def test_generation_failure_keeps_previous_config(
    client, session_factory, settings, fetcher_stub
) -> None:
    enable_auto_regeneration(session_factory)
    subscription_id = create_subscription(client)
    fetcher_stub.queue_content(CONTENT)
    refresh(client, subscription_id)
    before = current_checksum(settings)
    assert before is not None

    # type=kcp 可以被解析器接受，但当前生成器不会猜测其参数，因此没有可写入的节点。
    fetcher_stub.queue_content(KCP_ONLY_CONTENT)
    result = refresh(client, subscription_id)

    assert result["status"] == "success"
    assert "配置生成失败" in result["message"]
    assert "已保留上一份配置" in result["message"]
    assert current_checksum(settings) == before
    run = latest_run(session_factory)
    assert run.status == "success"
    assert "配置生成失败" in (run.message or "")


def test_manual_generate_returns_conflict_while_generation_is_running(client, fetcher_stub) -> None:
    subscription_id = create_subscription(client)
    fetcher_stub.queue_content(CONTENT)
    refresh(client, subscription_id)

    with mihomo_generate_lock():
        response = client.post("/api/config/generate")

    assert response.status_code == 409
    assert "配置正在生成中" in response.json()["detail"]


def test_refresh_succeeds_when_auto_generation_is_busy(
    client, session_factory, settings, fetcher_stub
) -> None:
    enable_auto_regeneration(session_factory)
    subscription_id = create_subscription(client)
    fetcher_stub.queue_content(CONTENT)

    with mihomo_generate_lock():
        result = refresh(client, subscription_id)

    assert result["status"] == "success"
    assert "配置正在生成中，本次未重新生成" in result["message"]
    assert config_store.read_current(settings).exists is False
    assert latest_run(session_factory).status == "success"


def test_shared_nodes_from_multiple_subscriptions_are_generated(
    client, session_factory, settings, fetcher_stub
) -> None:
    enable_auto_regeneration(session_factory)
    first = create_subscription(client, name="机场 A")
    second = create_subscription(client, name="机场 B")

    fetcher_stub.queue_content(CONTENT)
    refresh(client, first)
    fetcher_stub.queue_content(CONTENT)
    refresh(client, second)

    with session_factory() as db:
        assert db.scalar(select(func.count()).select_from(Node)) == 2
        assert db.scalar(select(func.count()).select_from(NodeSubscription)) == 4

    assert sorted(proxy_names(settings)) == ["A节点", "B节点"]
