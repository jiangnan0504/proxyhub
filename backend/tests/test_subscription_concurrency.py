"""订阅刷新并发控制测试。

覆盖：并发刷新被拒绝、不同订阅互不影响、重复刷新幂等、
失败刷新不清空上一份有效节点、以及锁只作用于单进程这一前提。
"""

from __future__ import annotations

import threading

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.models.node import Node
from app.models.subscription import Subscription
from app.services import subscription_service

UUID_A = "11111111-1111-4111-8111-111111111111"
UUID_B = "22222222-2222-4222-8222-222222222222"

CONTENT = "\n".join(
    [
        f"vless://{UUID_A}@node-a.example.com:443?security=tls&type=ws&path=%2Fws#A节点",
        f"vless://{UUID_B}@node-b.example.com:8443?security=tls#B节点",
    ]
)


def create_subscription(client: TestClient, name: str = "并发测试订阅") -> dict:
    response = client.post(
        "/api/subscriptions",
        json={"name": name, "url": f"https://sub.example.com/sub/{name}"},
    )
    assert response.status_code == 201, response.text
    return response.json()


def refresh(client: TestClient, subscription_id: int) -> dict:
    response = client.post(f"/api/subscriptions/{subscription_id}/refresh")
    assert response.status_code == 200, response.text
    return response.json()


def _node_count(session) -> int:
    return session.scalar(select(func.count()).select_from(Node)) or 0


class BlockingFetcher:
    """在 fetch 处阻塞，用来制造"刷新进行中"的窗口。"""

    def __init__(self, started: threading.Event, release: threading.Event, content: str) -> None:
        self.started = started
        self.release = release
        self.content = content

    def fetch(self, url: str):
        from app.services.subscription_fetcher import FetchResult

        self.started.set()
        if not self.release.wait(timeout=15):
            raise AssertionError("测试没有及时释放阻塞的抓取器")
        return FetchResult(
            content=self.content,
            status_code=200,
            content_type="text/plain; charset=utf-8",
            masked_url="https://sub.example.com/***",
            redirects=0,
            bytes_read=len(self.content.encode("utf-8")),
        )


# --------------------------------------------------------------------------- #
# 并发
# --------------------------------------------------------------------------- #

def test_concurrent_refresh_of_same_subscription_is_rejected(
    client: TestClient, session_factory, fetcher_stub
) -> None:
    subscription = create_subscription(client)

    started = threading.Event()
    release = threading.Event()
    outcome: dict[str, object] = {}

    def worker() -> None:
        with session_factory() as db:
            target = db.get(Subscription, subscription["id"])
            outcome["result"] = subscription_service.refresh_subscription(
                db, target, BlockingFetcher(started, release, CONTENT)
            )

    thread = threading.Thread(target=worker, name="refresh-worker")
    thread.start()
    try:
        assert started.wait(timeout=15), "后台刷新没有启动"

        response = client.post(f"/api/subscriptions/{subscription['id']}/refresh")
        assert response.status_code == 409
        assert response.json()["code"] == "conflict"
    finally:
        release.set()
        thread.join(timeout=15)

    assert not thread.is_alive()
    assert outcome["result"].status == "success"  # type: ignore[union-attr]

    # 另一路被拒绝的刷新没有写坏数据：节点数仍是 2
    with session_factory() as db:
        assert _node_count(db) == 2


def test_lock_is_scoped_per_subscription(
    client: TestClient, session_factory, fetcher_stub
) -> None:
    first = create_subscription(client, "订阅一")
    second = create_subscription(client, "订阅二")

    started = threading.Event()
    release = threading.Event()
    outcome: dict[str, object] = {}

    def worker() -> None:
        with session_factory() as db:
            target = db.get(Subscription, first["id"])
            outcome["result"] = subscription_service.refresh_subscription(
                db, target, BlockingFetcher(started, release, CONTENT)
            )

    thread = threading.Thread(target=worker, name="refresh-worker")
    thread.start()
    try:
        assert started.wait(timeout=15)

        fetcher_stub.queue_content(CONTENT)
        result = refresh(client, second["id"])
        assert result["status"] == "success"
        assert result["node_count"] == 2
    finally:
        release.set()
        thread.join(timeout=15)
    assert not thread.is_alive()


# --------------------------------------------------------------------------- #
# 幂等与失败保护
# --------------------------------------------------------------------------- #

def test_repeated_refresh_is_idempotent(client: TestClient, fetcher_stub, session) -> None:
    subscription = create_subscription(client)

    fetcher_stub.queue_content(CONTENT)
    first = refresh(client, subscription["id"])
    assert first["status"] == "success"
    assert first["added"] == 2

    fetcher_stub.queue_content(CONTENT)
    second = refresh(client, subscription["id"])
    assert second["status"] == "success"
    assert second["added"] == 0
    assert second["removed"] == 0
    assert second["node_count"] == 2

    assert _node_count(session) == 2


def test_failed_refresh_keeps_previous_nodes(
    client: TestClient, fetcher_stub, session
) -> None:
    subscription = create_subscription(client)

    fetcher_stub.queue_content(CONTENT)
    assert refresh(client, subscription["id"])["node_count"] == 2

    from app.services.subscription_fetcher import FetchError

    fetcher_stub.queue_error(FetchError("network", "网络错误：模拟失败"))
    failed = refresh(client, subscription["id"])

    assert failed["status"] == "failed"
    assert failed["node_count"] == 2
    assert _node_count(session) == 2

    detail = client.get(f"/api/subscriptions/{subscription['id']}").json()
    assert detail["last_refresh_status"] == "failed"
    assert detail["node_count"] == 2


def test_lock_is_released_after_failure(client: TestClient, fetcher_stub) -> None:
    """失败路径也必须释放锁，否则该订阅会永久无法刷新。"""
    from app.services.subscription_fetcher import FetchError

    subscription = create_subscription(client)

    fetcher_stub.queue_error(FetchError("network", "模拟失败"))
    assert refresh(client, subscription["id"])["status"] == "failed"

    fetcher_stub.queue_content(CONTENT)
    assert refresh(client, subscription["id"])["status"] == "success"