"""SQLite 批量查询分片测试。

覆盖：分片辅助函数本身，以及所有使用 ``IN (...)`` 的调用点在
"单批参数上限被跨过"时的行为一致性（不重复、不误删）。
"""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.db.chunking import DEFAULT_CHUNK_SIZE, iter_chunks
from app.models.node import Node
from app.models.subscription import Subscription
from app.services import node_service

SMALL_CHUNK = 3


# --------------------------------------------------------------------------- #
# 分片辅助函数
# --------------------------------------------------------------------------- #

def test_iter_chunks_splits_into_fixed_size() -> None:
    chunks = list(iter_chunks(range(10), size=4))
    assert [len(chunk) for chunk in chunks] == [4, 4, 2]
    assert [item for chunk in chunks for item in chunk] == list(range(10))


@pytest.mark.parametrize("size", [1, 2, 5])
def test_iter_chunks_never_loses_or_duplicates(size: int) -> None:
    values = [f"v{index}" for index in range(23)]
    flattened = [item for chunk in iter_chunks(values, size=size) for item in chunk]
    assert flattened == values


def test_iter_chunks_handles_empty_input() -> None:
    assert list(iter_chunks([])) == []


def test_iter_chunks_default_size_is_reasonable() -> None:
    # 必须明显低于任何已知的 SQLite 参数上限（现代构建 32766，老构建 999）
    assert 0 < DEFAULT_CHUNK_SIZE < 999


@pytest.mark.parametrize("size", [0, -1])
def test_iter_chunks_rejects_invalid_size(size: int) -> None:
    with pytest.raises(ValueError):
        list(iter_chunks([1, 2, 3], size=size))


# --------------------------------------------------------------------------- #
# 调用点：跨分片边界时结果必须与不分片一致
# --------------------------------------------------------------------------- #

def _links(count: int, prefix: str = "node") -> list[str]:
    links = []
    for index in range(count):
        node_uuid = uuid.UUID(int=index + 1)
        links.append(f"vless://{node_uuid}@{prefix}-{index}.example.com:443?security=tls#节点{index}")
    return links


def test_import_across_chunk_boundaries(
    client: TestClient, session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.chunking.DEFAULT_CHUNK_SIZE", SMALL_CHUNK)

    payload = "\n".join(_links(10))
    response = client.post("/api/nodes/import", json={"content": payload})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["added"] == 10
    assert body["failed"] == 0

    assert session.scalar(select(func.count()).select_from(Node)) == 10

    # 再导入一次：全部识别为重复，且不会重复写入
    again = client.post("/api/nodes/import", json={"content": payload}).json()
    assert again["added"] == 0
    assert again["duplicate"] == 10
    assert session.scalar(select(func.count()).select_from(Node)) == 10


def test_node_sources_across_chunk_boundaries(
    client: TestClient, session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.chunking.DEFAULT_CHUNK_SIZE", SMALL_CHUNK)

    subscription = client.post(
        "/api/subscriptions", json={"name": "来源测试", "url": "https://sub.example.com/x"}
    ).json()

    links = _links(8)
    client.post("/api/nodes/import", json={"content": "\n".join(links)})

    node_ids = list(session.scalars(select(Node.id).order_by(Node.id)))
    assert len(node_ids) == 8

    # 手动建立来源关系，避免依赖抓取
    from app.models.node_subscription import NodeSubscription

    for node_id in node_ids:
        session.add(NodeSubscription(node_id=node_id, subscription_id=subscription["id"]))
    session.commit()

    sources = node_service.node_sources(session, node_ids)
    assert set(sources) == set(node_ids)
    for names in sources.values():
        assert names == ["来源测试"]

    listing = client.get("/api/nodes?page_size=100").json()
    assert all(item["subscription_names"] == ["来源测试"] for item in listing["items"])


def test_refresh_across_chunk_boundaries(
    client: TestClient, session, fetcher_stub, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.chunking.DEFAULT_CHUNK_SIZE", SMALL_CHUNK)

    subscription = client.post(
        "/api/subscriptions", json={"name": "分片刷新", "url": "https://sub.example.com/y"}
    ).json()

    fetcher_stub.queue_content("\n".join(_links(9, prefix="refresh")))
    first = client.post(f"/api/subscriptions/{subscription['id']}/refresh").json()
    assert first["status"] == "success"
    assert first["added"] == 9

    # 第二次只保留 4 个节点：另外 5 个应被正确判为"不再提供"并删除
    fetcher_stub.queue_content("\n".join(_links(9, prefix="refresh")[:4]))
    second = client.post(f"/api/subscriptions/{subscription['id']}/refresh").json()
    assert second["status"] == "success"
    assert second["removed"] == 5
    assert second["node_count"] == 4
    assert session.scalar(select(func.count()).select_from(Node)) == 4


def test_refresh_keeps_nodes_shared_with_other_subscriptions(
    client: TestClient, session, fetcher_stub, monkeypatch: pytest.MonkeyPatch
) -> None:
    """跨分片统计"是否还有其他订阅提供"时不能误删共享节点。"""
    monkeypatch.setattr("app.db.chunking.DEFAULT_CHUNK_SIZE", SMALL_CHUNK)

    shared = "\n".join(_links(6, prefix="shared"))
    first = client.post(
        "/api/subscriptions", json={"name": "订阅甲", "url": "https://sub.example.com/a"}
    ).json()
    second = client.post(
        "/api/subscriptions", json={"name": "订阅乙", "url": "https://sub.example.com/b"}
    ).json()

    fetcher_stub.queue_content(shared)
    assert client.post(f"/api/subscriptions/{first['id']}/refresh").json()["added"] == 6
    fetcher_stub.queue_content(shared)
    assert client.post(f"/api/subscriptions/{second['id']}/refresh").json()["duplicate"] == 6

    # 订阅甲不再提供任何节点：节点仍被订阅乙提供，必须保留
    fetcher_stub.queue_content("")
    empty = client.post(f"/api/subscriptions/{first['id']}/refresh").json()
    assert empty["status"] == "empty"
    assert session.scalar(select(func.count()).select_from(Node)) == 6

    # 订阅乙也不再提供：此时节点才允许被删除
    fetcher_stub.queue_content("")
    assert client.post(f"/api/subscriptions/{second['id']}/refresh").json()["status"] == "empty"
    assert session.scalar(select(func.count()).select_from(Node)) == 6  # 空订阅不删节点

    # 用"有效的非空但不同的内容"驱动真正的移除路径
    fetcher_stub.queue_content("\n".join(_links(2, prefix="only-one")))
    result = client.post(f"/api/subscriptions/{second['id']}/refresh").json()
    assert result["node_count"] == 2
    assert session.scalar(select(func.count()).select_from(Node)) == 8  # 2 新 + 6 由订阅甲保留


def test_delete_subscription_across_chunk_boundaries(
    client: TestClient, session, fetcher_stub, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.chunking.DEFAULT_CHUNK_SIZE", SMALL_CHUNK)

    subscription = client.post(
        "/api/subscriptions", json={"name": "待删除", "url": "https://sub.example.com/z"}
    ).json()
    fetcher_stub.queue_content("\n".join(_links(7, prefix="del")))
    assert client.post(f"/api/subscriptions/{subscription['id']}/refresh").json()["added"] == 7

    response = client.delete(f"/api/subscriptions/{subscription['id']}")
    assert response.status_code == 200, response.text
    assert response.json()["removed_nodes"] == 7
    assert session.scalar(select(func.count()).select_from(Node)) == 0
    assert session.scalar(select(func.count()).select_from(Subscription)) == 0


# --------------------------------------------------------------------------- #
# 真实规模：远超单批参数上限
# --------------------------------------------------------------------------- #

def test_large_import_beyond_default_chunk(client: TestClient, session) -> None:
    """一次性导入 1200 个节点（> 2 个默认分片），验证分片路径在真实规模下正确。"""
    total = 1200
    payload = "\n".join(_links(total, prefix="bulk"))

    response = client.post("/api/nodes/import", json={"content": payload})
    assert response.status_code == 200, response.text
    assert response.json()["added"] == total
    assert session.scalar(select(func.count()).select_from(Node)) == total

    listing = client.get("/api/nodes?page_size=100")
    assert listing.status_code == 200
    assert listing.json()["meta"]["total"] == total

    # 再导入一次全部识别为重复，说明分片查询覆盖了所有已存在的指纹
    again = client.post("/api/nodes/import", json={"content": payload}).json()
    assert again["added"] == 0
    assert again["duplicate"] == total