"""节点去重与多订阅来源关系验证（含数据库级核对）。

与 ``test_subscriptions_api.py`` 的侧重不同：这里不只看接口返回值，
还直接核对 ``nodes`` / ``node_subscriptions`` 两张表，确认：

* 两个订阅提供同一个节点时只保存一条节点记录；
* 来源关系是两条（每个订阅一条），重复刷新不会产生重复行；
* 某个订阅不再提供该节点时只解除它自己的来源关系，节点与其他订阅的关系保留；
* 删除订阅时的清理行为：共享节点保留、孤立节点清除。

所有订阅内容都由测试桩提供，不访问网络。
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.node import Node, NodeOrigin
from app.models.node_subscription import NodeSubscription
from app.models.subscription import Subscription
from app.services.share_link_parser import parse_subscription_content

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
SHARED_SERVER = "shared.example.com"

# 两条订阅提供“完全相同”的节点：协议、服务器、端口与认证参数一致，只有备注（名称）不同
SHARED_LINK_FROM_A = f"vless://{UUID}@{SHARED_SERVER}:443?security=tls&type=ws&path=%2Fws#机场A的备注"
SHARED_LINK_FROM_B = f"vless://{UUID}@{SHARED_SERVER}:443?security=tls&type=ws&path=%2Fws#机场B的备注"

ONLY_A_LINK = "trojan://only-a-password@only-a.example.com:8443?sni=a.example.com#A独有节点"
ONLY_B_LINK = "trojan://only-b-password@only-b.example.com:8443?sni=b.example.com#B独有节点"

DEFAULT_PAGE = {"page_size": 100}


def payload(*links: str) -> str:
    return "\n".join(links)


def create_subscription(client: TestClient, name: str, host: str) -> dict:
    response = client.post(
        "/api/subscriptions",
        json={"name": name, "url": f"https://{host}.example.com/sub?token={host}-token", "enabled": True},
    )
    assert response.status_code == 201, response.text
    return response.json()


def refresh(client: TestClient, subscription_id: int) -> dict:
    response = client.post(f"/api/subscriptions/{subscription_id}/refresh")
    assert response.status_code == 200, response.text
    return response.json()


def delete_subscription(client: TestClient, subscription_id: int) -> dict:
    response = client.delete(f"/api/subscriptions/{subscription_id}")
    assert response.status_code == 200, response.text
    return response.json()


def node_row(session: Session, server: str) -> Node:
    """按服务器地址取节点记录（绕过接口，直接读表）。"""
    session.expire_all()
    return session.scalars(select(Node).where(Node.server == server)).one()


def link_rows(session: Session, node_id: int) -> list[NodeSubscription]:
    session.expire_all()
    return list(session.scalars(select(NodeSubscription).where(NodeSubscription.node_id == node_id)))


def row_count(session: Session, model: type) -> int:
    session.expire_all()
    return session.scalar(select(func.count()).select_from(model)) or 0


def api_nodes(client: TestClient) -> list[dict]:
    return client.get("/api/nodes", params=DEFAULT_PAGE).json()["items"]


def prepare_shared_node(client: TestClient, fetcher_stub) -> tuple[dict, dict]:
    """建立两条订阅：A 与 B 都提供同一个节点。"""
    first = create_subscription(client, "机场A", "sub-a")
    second = create_subscription(client, "机场B", "sub-b")

    fetcher_stub.queue_content(payload(SHARED_LINK_FROM_A))
    assert refresh(client, first["id"])["added"] == 1

    fetcher_stub.queue_content(payload(SHARED_LINK_FROM_B))
    result = refresh(client, second["id"])
    # 节点已存在：不新增节点，只补一条来源关系
    assert result["added"] == 0
    return first, second


# --------------------------------------------------------------------------- #
# 去重与来源关系
# --------------------------------------------------------------------------- #

def test_two_subscriptions_sharing_same_node_keep_one_row_and_two_links(
    client: TestClient, fetcher_stub, session: Session
) -> None:
    first, second = prepare_shared_node(client, fetcher_stub)

    # 数据库：只有一条节点记录，但有两条来源关系（每个订阅一条）
    assert row_count(session, Node) == 1
    assert row_count(session, NodeSubscription) == 2
    assert row_count(session, Subscription) == 2

    shared = node_row(session, SHARED_SERVER)
    links = link_rows(session, shared.id)
    assert len(links) == 2
    assert {link.subscription_id for link in links} == {first["id"], second["id"]}
    assert all(link.last_seen_at is not None for link in links)

    # 同一个 (node_id, subscription_id) 不会重复
    assert len({(link.node_id, link.subscription_id) for link in links}) == 2

    # 指纹由规范化协议参数决定，与备注（节点名称）无关
    fingerprint_from_a = parse_subscription_content(SHARED_LINK_FROM_A).nodes[0].fingerprint
    fingerprint_from_b = parse_subscription_content(SHARED_LINK_FROM_B).nodes[0].fingerprint
    assert fingerprint_from_a == fingerprint_from_b == shared.fingerprint
    assert len(shared.fingerprint) == 64
    assert shared.fingerprint == shared.fingerprint.lower()

    # 来源信息：订阅节点、非手动维护、无人工备注
    assert shared.origin == NodeOrigin.subscription.value
    assert shared.manual_override is False
    assert shared.remark is None
    assert shared.enabled is True

    # 接口视角：两条订阅都能查到该节点，且指纹不外泄
    listing = api_nodes(client)
    assert len(listing) == 1
    assert sorted(listing[0]["subscription_names"]) == ["机场A", "机场B"]
    assert "fingerprint" not in listing[0]
    assert shared.fingerprint not in client.get("/api/nodes", params=DEFAULT_PAGE).text

    for subscription in (first, second):
        filtered = client.get(
            "/api/nodes", params={"subscription_id": subscription["id"], "page_size": 100}
        ).json()
        assert [item["server"] for item in filtered["items"]] == [SHARED_SERVER]


def test_node_name_follows_the_last_refresh_but_fingerprint_stays(
    client: TestClient, fetcher_stub, session: Session
) -> None:
    """备注不同不影响去重；名称按当前设计由最后一次刷新写入。"""
    first, second = prepare_shared_node(client, fetcher_stub)

    # B 刷新时把名称改写为自己提供的备注（同一节点，仍只有一条记录）
    shared = node_row(session, SHARED_SERVER)
    assert shared.name == "机场B的备注"

    fetcher_stub.queue_content(payload(SHARED_LINK_FROM_A))
    refresh(client, first["id"])
    shared = node_row(session, SHARED_SERVER)
    assert shared.name == "机场A的备注"
    assert shared.fingerprint == parse_subscription_content(SHARED_LINK_FROM_A).nodes[0].fingerprint
    assert row_count(session, Node) == 1
    assert len(link_rows(session, shared.id)) == 2


def test_repeated_refresh_does_not_duplicate_node_or_link(
    client: TestClient, fetcher_stub, session: Session
) -> None:
    first, second = prepare_shared_node(client, fetcher_stub)
    shared = node_row(session, SHARED_SERVER)
    link_before = [link for link in link_rows(session, shared.id) if link.subscription_id == first["id"]][0]
    seen_before = link_before.last_seen_at

    fetcher_stub.queue_content(payload(SHARED_LINK_FROM_A))
    again = refresh(client, first["id"])

    assert again["added"] == 0
    assert again["node_count"] == 1

    assert row_count(session, Node) == 1
    links = link_rows(session, shared.id)
    assert len(links) == 2
    link_after = [link for link in links if link.subscription_id == first["id"]][0]
    assert link_after.last_seen_at >= seen_before


def test_node_subscription_unique_constraint_is_enforced(
    client: TestClient, fetcher_stub, session: Session
) -> None:
    """数据库层的唯一约束必须挡住重复来源关系，而不是只靠应用逻辑。"""
    first, _second = prepare_shared_node(client, fetcher_stub)
    shared = node_row(session, SHARED_SERVER)

    session.add(NodeSubscription(node_id=shared.id, subscription_id=first["id"]))
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()

    assert len(link_rows(session, shared.id)) == 2


# --------------------------------------------------------------------------- #
# 来源变化与删除订阅
# --------------------------------------------------------------------------- #

def test_removing_one_source_keeps_node_and_other_link(
    client: TestClient, fetcher_stub, session: Session
) -> None:
    first, second = prepare_shared_node(client, fetcher_stub)

    # 机场A 不再提供该节点，但机场B 仍提供
    fetcher_stub.queue_content(payload(ONLY_A_LINK))
    result = refresh(client, first["id"])

    assert result["removed"] == 0
    assert result["added"] == 1  # 新增 A 独有节点

    # 节点保留，只有 A 的来源关系被解除
    shared = node_row(session, SHARED_SERVER)
    assert [link.subscription_id for link in link_rows(session, shared.id)] == [second["id"]]

    assert row_count(session, Node) == 2
    assert row_count(session, NodeSubscription) == 2

    # 接口视角：A 已查不到该节点，B 仍能查到
    by_a = client.get("/api/nodes", params={"subscription_id": first["id"], "page_size": 100}).json()
    assert [item["server"] for item in by_a["items"]] == ["only-a.example.com"]
    by_b = client.get("/api/nodes", params={"subscription_id": second["id"], "page_size": 100}).json()
    assert [item["server"] for item in by_b["items"]] == [SHARED_SERVER]


def test_delete_subscription_keeps_shared_node_then_cleans_orphan(
    client: TestClient, fetcher_stub, session: Session
) -> None:
    first, second = prepare_shared_node(client, fetcher_stub)

    # 删除机场A：共享节点仍被 B 提供，必须保留
    result_a = delete_subscription(client, first["id"])
    assert result_a == {"removed_nodes": 0, "kept_nodes": 1}
    assert row_count(session, Node) == 1
    assert row_count(session, NodeSubscription) == 1

    shared = node_row(session, SHARED_SERVER)
    assert [link.subscription_id for link in link_rows(session, shared.id)] == [second["id"]]

    # 删除机场B：节点已无任何来源，按现有规则清理孤立节点
    result_b = delete_subscription(client, second["id"])
    assert result_b == {"removed_nodes": 1, "kept_nodes": 0}
    assert row_count(session, Node) == 0
    assert row_count(session, NodeSubscription) == 0
    assert row_count(session, Subscription) == 0
    assert api_nodes(client) == []
