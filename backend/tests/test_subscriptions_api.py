"""机场订阅接口、刷新失败保护与来源关系测试。"""

from __future__ import annotations

import base64
import logging

import pytest
from fastapi.testclient import TestClient

from app.services import subscription_service
from app.services.share_link_parser import ParsedNode, SubscriptionParseResult
from app.services.subscription_fetcher import FetchError

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
UUID_2 = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
UUID_3 = "12345678-1234-1234-1234-123456789abc"
TOKEN = "top-secret-token"
SUB_URL = f"https://sub.example.com/api/v1/client/subscribe?token={TOKEN}"

VLESS_LINK = f"vless://{UUID}@node-a.example.com:443?security=tls&type=ws&path=%2Fws#A站节点"
VLESS_LINK_2 = f"vless://{UUID_2}@node-b.example.com:443?security=tls#B站节点"
TROJAN_LINK = "trojan://secret-password@node-c.example.com:8443?sni=c.example.com#C站节点"
ANYTLS_LINK = (
    "anytls://anytls-secret@node-d.example.com:443"
    "?sni=d.example.com&fp=chrome&insecure=1#D站节点"
)
HYSTERIA2_LINK = (
    "hysteria2://hy2-secret@node-e.example.com:8443"
    "?sni=e.example.com&obfs=salamander&obfs-password=obfs-secret&alpn=h3#E站节点"
)


def payload(*links: str) -> str:
    return "\n".join(links)


def create_subscription(client: TestClient, name: str = "主机场", url: str = SUB_URL) -> dict:
    response = client.post("/api/subscriptions", json={"name": name, "url": url, "enabled": True})
    assert response.status_code == 201, response.text
    return response.json()


def refresh(client: TestClient, subscription_id: int) -> dict:
    response = client.post(f"/api/subscriptions/{subscription_id}/refresh")
    assert response.status_code == 200, response.text
    return response.json()


def node_total(client: TestClient) -> int:
    return client.get("/api/nodes").json()["meta"]["total"]


def node_names(client: TestClient) -> list[str]:
    return [item["name"] for item in client.get("/api/nodes", params={"page_size": 100}).json()["items"]]


# --------------------------------------------------------------------------- #
# 订阅 CRUD 与脱敏
# --------------------------------------------------------------------------- #

def test_create_subscription_masks_url_in_response(client: TestClient) -> None:
    body = create_subscription(client)
    assert TOKEN not in str(body)
    assert body["url_masked"].startswith("https://sub.example.com/")
    assert "/api/" not in body["url_masked"]
    assert body["last_refresh_status"] == "never"
    assert body["node_count"] == 0


def test_subscription_list_and_detail_never_expose_token(client: TestClient) -> None:
    subscription = create_subscription(client)

    listing = client.get("/api/subscriptions").json()
    assert TOKEN not in str(listing)
    assert listing["items"][0]["url_masked"] == subscription["url_masked"]

    detail = client.get(f"/api/subscriptions/{subscription['id']}")
    assert detail.status_code == 200
    assert TOKEN not in detail.text


def test_reveal_endpoint_returns_full_url_only_on_request(client: TestClient) -> None:
    subscription = create_subscription(client)
    response = client.get(f"/api/subscriptions/{subscription['id']}/url")
    assert response.status_code == 200
    assert response.json()["url"] == SUB_URL


@pytest.mark.parametrize(
    "url",
    [
        "ftp://sub.example.com/sub",
        "http://user:pass@sub.example.com/sub",
        "localhost:8080/sub",
        "https://sub.example.com:99999/sub",
    ],
)
def test_create_subscription_rejects_invalid_url(client: TestClient, url: str) -> None:
    response = client.post("/api/subscriptions", json={"name": "坏订阅", "url": url})
    assert response.status_code == 422


def test_update_subscription_can_keep_url_unchanged(client: TestClient) -> None:
    subscription = create_subscription(client)
    response = client.patch(f"/api/subscriptions/{subscription['id']}", json={"name": "改名后的订阅"})
    assert response.status_code == 200
    assert response.json()["name"] == "改名后的订阅"

    assert client.get(f"/api/subscriptions/{subscription['id']}/url").json()["url"] == SUB_URL

    response = client.patch(
        f"/api/subscriptions/{subscription['id']}", json={"url": "https://new.example.com/sub?token=zzz-new-token"}
    )
    assert response.status_code == 200
    assert "zzz-new-token" not in response.text
    assert client.get(f"/api/subscriptions/{subscription['id']}/url").json()["url"].endswith("token=zzz-new-token")

    assert client.get("/api/subscriptions/999999").status_code == 404


# --------------------------------------------------------------------------- #
# 刷新：成功、幂等、移除
# --------------------------------------------------------------------------- #

def test_refresh_success_creates_subscription_nodes(client: TestClient, fetcher_stub) -> None:
    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(VLESS_LINK, TROJAN_LINK))

    result = refresh(client, subscription["id"])
    assert result["status"] == "success"
    assert result["added"] == 2
    assert result["node_count"] == 2
    assert TOKEN not in str(result)

    nodes = client.get("/api/nodes", params={"origin": "subscription"}).json()
    assert nodes["meta"]["total"] == 2
    assert {item["origin"] for item in nodes["items"]} == {"subscription"}
    assert all(item["subscription_names"] == ["主机场"] for item in nodes["items"])

    detail = client.get(f"/api/subscriptions/{subscription['id']}").json()
    assert detail["last_refresh_status"] == "success"
    assert detail["last_refresh_at"] is not None
    assert detail["last_error"] is None


def test_refresh_imports_anytls_and_hysteria2(client: TestClient, fetcher_stub) -> None:
    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(ANYTLS_LINK, HYSTERIA2_LINK))

    result = refresh(client, subscription["id"])
    assert result["status"] == "success"
    assert result["added"] == 2
    assert result["node_count"] == 2

    nodes = {
        item["name"]: item
        for item in client.get("/api/nodes", params={"page_size": 100}).json()["items"]
    }
    assert nodes["D站节点"]["protocol"] == "anytls"
    assert nodes["D站节点"]["params"]["allow_insecure"] is True
    assert nodes["E站节点"]["protocol"] == "hysteria2"
    assert nodes["E站节点"]["params"]["obfs_password"] == "obfs-secret"


def test_refresh_is_idempotent(client: TestClient, fetcher_stub) -> None:
    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(VLESS_LINK, TROJAN_LINK))
    refresh(client, subscription["id"])

    fetcher_stub.queue_content(payload(VLESS_LINK, TROJAN_LINK))
    result = refresh(client, subscription["id"])

    assert result["added"] == 0
    assert result["duplicate"] == 2
    assert result["node_count"] == 2
    assert node_total(client) == 2


def test_refresh_removes_nodes_no_longer_provided(client: TestClient, fetcher_stub) -> None:
    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(VLESS_LINK, VLESS_LINK_2, TROJAN_LINK))
    assert refresh(client, subscription["id"])["node_count"] == 3

    fetcher_stub.queue_content(payload(VLESS_LINK, TROJAN_LINK))
    result = refresh(client, subscription["id"])

    assert result["removed"] == 1
    assert result["node_count"] == 2
    assert "B站节点" not in node_names(client)


def test_refresh_reports_partial_when_some_lines_fail(client: TestClient, fetcher_stub) -> None:
    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(VLESS_LINK, "vless://broken@node-x.example.com:443", TROJAN_LINK))

    result = refresh(client, subscription["id"])
    assert result["status"] == "partial"
    assert result["added"] == 2
    assert result["failed"] == 1
    assert result["error"]
    assert UUID not in result["error"]

    detail = client.get(f"/api/subscriptions/{subscription['id']}").json()
    assert detail["last_refresh_status"] == "partial"
    assert detail["last_error"]


# --------------------------------------------------------------------------- #
# 刷新：失败保护
# --------------------------------------------------------------------------- #

def test_refresh_network_failure_keeps_existing_nodes(client: TestClient, fetcher_stub) -> None:
    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(VLESS_LINK, TROJAN_LINK))
    refresh(client, subscription["id"])

    fetcher_stub.queue_error(FetchError("timeout", "连接订阅服务器超时"))
    result = refresh(client, subscription["id"])

    assert result["status"] == "failed"
    assert result["added"] == 0
    assert node_total(client) == 2
    assert result["node_count"] == 2

    detail = client.get(f"/api/subscriptions/{subscription['id']}").json()
    assert detail["last_refresh_status"] == "failed"
    assert detail["last_error"] == "连接订阅服务器超时"
    assert detail["node_count"] == 2


def test_refresh_blank_response_is_empty_and_keeps_existing_nodes(client: TestClient, fetcher_stub) -> None:
    """空白响应 = 内容可识别但确实没有节点：既不是成功，也不能删旧节点。"""
    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(VLESS_LINK, TROJAN_LINK))
    refresh(client, subscription["id"])

    fetcher_stub.queue_content("\n\n   \n")
    result = refresh(client, subscription["id"])

    assert result["status"] == "empty"
    assert result["added"] == 0 and result["removed"] == 0
    assert result["node_count"] == 2
    assert node_total(client) == 2

    detail = client.get(f"/api/subscriptions/{subscription['id']}").json()
    assert detail["last_refresh_status"] == "empty"
    assert detail["last_error"] is None
    assert detail["node_count"] == 2


def test_refresh_empty_base64_list_is_empty(client: TestClient, fetcher_stub) -> None:
    """Base64 解码成功但解出的是空列表：属于"有效但为空"。"""
    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(VLESS_LINK))
    refresh(client, subscription["id"])

    fetcher_stub.queue_content(base64.b64encode(b"\n").decode())
    result = refresh(client, subscription["id"])

    assert result["status"] == "empty"
    assert node_total(client) == 1
    assert client.get(f"/api/subscriptions/{subscription['id']}").json()["last_refresh_status"] == "empty"


def test_refresh_comment_only_base64_list_is_empty(client: TestClient, fetcher_stub) -> None:
    subscription = create_subscription(client)
    fetcher_stub.queue_content(base64.b64encode("# 只有注释\n\n".encode()).decode())

    result = refresh(client, subscription["id"])

    assert result["status"] == "empty"
    assert result["node_count"] == 0


def test_refresh_junk_base64_is_failure(client: TestClient, fetcher_stub) -> None:
    """能被 Base64 解码、但解出来不是链接列表：仍然算失败，不能算"有效为空"。"""
    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(VLESS_LINK))
    refresh(client, subscription["id"])

    fetcher_stub.queue_content(base64.b64encode(b"hello world, not a subscription").decode())
    result = refresh(client, subscription["id"])

    assert result["status"] == "failed"
    assert node_total(client) == 1


def test_refresh_unparsable_link_list_is_failure(client: TestClient, fetcher_stub) -> None:
    """内容被识别为分享链接列表，但没有任何一行能解析 → 失败，而不是"有效为空"。"""
    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(VLESS_LINK))
    refresh(client, subscription["id"])

    broken_lines = "\n".join(
        [
            "vless://bad-host@node.example.com:443",  # UUID 非法
            "trojan://@node.example.com:8443",  # 缺少密码
            "ss://not-base64#broken",
        ]
    )
    fetcher_stub.queue_content(broken_lines)
    result = refresh(client, subscription["id"])

    assert result["status"] == "failed"
    assert result["failed"] == 3
    assert node_total(client) == 1


def test_empty_status_is_exposed_by_list_and_detail_api(client: TestClient, fetcher_stub) -> None:
    subscription = create_subscription(client)
    fetcher_stub.queue_content("   ")
    refresh(client, subscription["id"])

    detail = client.get(f"/api/subscriptions/{subscription['id']}").json()
    listing = client.get("/api/subscriptions").json()

    assert detail["last_refresh_status"] == "empty"
    assert listing["items"][0]["last_refresh_status"] == "empty"
    assert listing["items"][0]["last_error"] is None


@pytest.mark.parametrize(
    ("content_kind", "parsed", "failed", "nodes", "expected"),
    [
        ("plain", 2, 0, 2, "success"),
        ("plain", 2, 1, 2, "partial"),
        ("empty", 0, 0, 0, "empty"),
        ("base64", 0, 0, 0, "empty"),
        ("plain", 0, 2, 0, "failed"),
        ("unknown", 0, 1, 0, "failed"),
    ],
)
def test_classify_refresh_status_semantics(
    content_kind: str, parsed: int, failed: int, nodes: int, expected: str
) -> None:
    """状态判定规则：只有"格式可识别且确实没有节点"才是 empty。"""
    result = SubscriptionParseResult(content_kind=content_kind, parsed_count=parsed, failed_count=failed)
    if nodes:
        result.nodes = [
            ParsedNode(protocol="vless", name=f"n{i}", server="n.example.com", port=443, params={})
            for i in range(nodes)
        ]
    assert subscription_service.classify_refresh_status(result) == expected


def test_refresh_unknown_format_keeps_existing_nodes(client: TestClient, fetcher_stub) -> None:
    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(VLESS_LINK))
    refresh(client, subscription["id"])

    fetcher_stub.queue_content("<html>403 Forbidden</html>")
    result = refresh(client, subscription["id"])

    assert result["status"] == "failed"
    assert result["message"]
    assert node_total(client) == 1


def test_refresh_rolls_back_partial_writes(client: TestClient, fetcher_stub, monkeypatch: pytest.MonkeyPatch) -> None:
    """写入阶段中途失败时不能留下部分数据。"""
    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(VLESS_LINK))
    refresh(client, subscription["id"])

    def boom(*args, **kwargs):
        raise RuntimeError("模拟写入失败")

    monkeypatch.setattr(subscription_service, "_remove_stale_nodes", boom)

    fetcher_stub.queue_content(payload(VLESS_LINK, VLESS_LINK_2, TROJAN_LINK))
    result = refresh(client, subscription["id"])

    assert result["status"] == "failed"
    assert node_total(client) == 1
    assert node_names(client) == ["A站节点"]
    assert client.get(f"/api/subscriptions/{subscription['id']}").json()["node_count"] == 1


def test_refresh_error_message_is_redacted(client: TestClient, fetcher_stub) -> None:
    subscription = create_subscription(client)
    fetcher_stub.queue_error(
        FetchError("network", f"网络错误：https://user:pw@sub.example.com/api?token={TOKEN}")
    )

    result = refresh(client, subscription["id"])
    assert result["status"] == "failed"
    assert TOKEN not in result["message"]
    assert "pw" not in result["message"]

    detail = client.get(f"/api/subscriptions/{subscription['id']}").json()
    assert TOKEN not in (detail["last_error"] or "")


def test_refresh_does_not_log_secrets(client: TestClient, fetcher_stub, caplog: pytest.LogCaptureFixture) -> None:
    subscription = create_subscription(client)
    with caplog.at_level(logging.DEBUG):
        fetcher_stub.queue_content(payload(VLESS_LINK, TROJAN_LINK))
        refresh(client, subscription["id"])
        fetcher_stub.queue_error(FetchError("http_status", "订阅服务器返回 HTTP 500"))
        refresh(client, subscription["id"])

    logged = "\n".join(record.getMessage() for record in caplog.records)
    assert TOKEN not in logged
    assert UUID not in logged
    assert "secret-password" not in logged
    assert VLESS_LINK not in logged


# --------------------------------------------------------------------------- #
# 来源关系
# --------------------------------------------------------------------------- #

def test_shared_node_survives_refresh_of_another_subscription(client: TestClient, fetcher_stub) -> None:
    first = create_subscription(client, name="机场一", url="https://a.example.com/sub?token=a")
    second = create_subscription(client, name="机场二", url="https://b.example.com/sub?token=b")

    fetcher_stub.queue_content(payload(VLESS_LINK, TROJAN_LINK))
    refresh(client, first["id"])

    fetcher_stub.queue_content(payload(VLESS_LINK))
    refresh(client, second["id"])
    assert node_total(client) == 2

    shared = [node for node in client.get("/api/nodes").json()["items"] if node["name"] == "A站节点"][0]
    assert sorted(shared["subscription_names"]) == ["机场一", "机场二"]

    # 机场一不再提供该节点，但机场二仍然提供，节点必须保留
    fetcher_stub.queue_content(payload(TROJAN_LINK))
    result = refresh(client, first["id"])
    assert result["removed"] == 0
    assert "A站节点" in node_names(client)

    # 删除机场一时同理
    delete_result = client.delete(f"/api/subscriptions/{first['id']}").json()
    assert delete_result["removed_nodes"] == 1  # 只有 C站节点 是机场一独有
    assert "A站节点" in node_names(client)


def test_manual_node_is_not_overwritten_or_deleted(client: TestClient, fetcher_stub) -> None:
    imported = client.post("/api/nodes/import", json={"content": VLESS_LINK}).json()
    assert imported["added"] == 1
    node = [item for item in client.get("/api/nodes").json()["items"] if item["name"] == "A站节点"][0]

    renamed = client.patch(f"/api/nodes/{node['id']}", json={"name": "我的手动节点"}).json()
    assert renamed["origin"] == "manual"

    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(VLESS_LINK, TROJAN_LINK))
    result = refresh(client, subscription["id"])

    assert result["added"] == 1  # 只新增了 C站节点
    assert result["duplicate"] == 1
    assert "我的手动节点" in node_names(client)
    assert "A站节点" not in node_names(client)

    refreshed_node = client.get(f"/api/nodes/{node['id']}").json()
    assert refreshed_node["name"] == "我的手动节点"
    assert refreshed_node["origin"] == "manual"
    assert refreshed_node["subscription_names"] == ["主机场"]

    # 订阅不再提供该节点时，手动节点依然保留
    fetcher_stub.queue_content(payload(TROJAN_LINK))
    refresh(client, subscription["id"])
    assert "我的手动节点" in node_names(client)


def _mark_node_as_panel(session, node_id: int, *, name: str) -> None:
    from app.models.node import Node

    node = session.get(Node, node_id)
    assert node is not None
    node.name = name
    node.origin = "panel"
    node.panel_id = 99
    node.inbound_id = 7
    node.client_email = "panel-client"
    node.sync_state = "linked"
    node.manual_override = False
    session.commit()


def test_panel_node_is_not_overwritten_by_subscription_refresh(
    client: TestClient, fetcher_stub, session
) -> None:
    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(VLESS_LINK))
    refresh(client, subscription["id"])
    node = [item for item in client.get("/api/nodes").json()["items"] if item["name"] == "A站节点"][0]
    node_id = node["id"]

    _mark_node_as_panel(session, node_id, name="面板节点")
    fetcher_stub.queue_content(payload(VLESS_LINK))
    result = refresh(client, subscription["id"])

    assert result["updated"] == 0
    assert result["duplicate"] == 1
    refreshed = client.get(f"/api/nodes/{node_id}").json()
    assert refreshed["name"] == "面板节点"
    assert refreshed["origin"] == "panel"
    assert refreshed["subscription_names"] == ["主机场"]


def test_panel_node_is_kept_when_subscription_drops_it(
    client: TestClient, fetcher_stub, session
) -> None:
    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(VLESS_LINK))
    refresh(client, subscription["id"])
    node = [item for item in client.get("/api/nodes").json()["items"] if item["name"] == "A站节点"][0]
    node_id = node["id"]

    _mark_node_as_panel(session, node_id, name="面板节点")
    fetcher_stub.queue_content(payload(TROJAN_LINK))
    result = refresh(client, subscription["id"])

    assert result["removed"] == 0
    assert node_total(client) == 2
    refreshed = client.get(f"/api/nodes/{node_id}").json()
    assert refreshed["name"] == "面板节点"
    assert refreshed["origin"] == "panel"
    assert refreshed["subscription_names"] == []


def test_delete_subscription_keeps_nodes_when_requested(client: TestClient, fetcher_stub) -> None:
    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(VLESS_LINK, TROJAN_LINK))
    refresh(client, subscription["id"])

    result = client.delete(f"/api/subscriptions/{subscription['id']}", params={"delete_nodes": False}).json()
    assert result["removed_nodes"] == 0
    assert result["kept_nodes"] == 2
    assert node_total(client) == 2

    listing = client.get("/api/nodes", params={"origin": "subscription"}).json()
    assert all(item["subscription_names"] == [] for item in listing["items"])


def test_delete_subscription_removes_only_its_own_nodes(client: TestClient, fetcher_stub) -> None:
    subscription = create_subscription(client)
    fetcher_stub.queue_content(payload(VLESS_LINK, TROJAN_LINK))
    refresh(client, subscription["id"])
    client.post("/api/nodes/import", json={"content": VLESS_LINK_2})

    result = client.delete(f"/api/subscriptions/{subscription['id']}").json()
    assert result["removed_nodes"] == 2
    assert node_total(client) == 1
    assert node_names(client) == ["B站节点"]


def test_delete_unknown_subscription_returns_404(client: TestClient) -> None:
    assert client.delete("/api/subscriptions/424242").status_code == 404
