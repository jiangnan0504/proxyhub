"""节点连通性探测测试。"""

from __future__ import annotations

import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager

from fastapi.testclient import TestClient

from app.services import node_connectivity
from app.services.node_connectivity import ConnectivityOutcome


@contextmanager
def tcp_server() -> Iterator[int]:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(0.2)
    port = server.getsockname()[1]
    stopped = threading.Event()

    def accept_once() -> None:
        while not stopped.is_set():
            try:
                connection, _ = server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            connection.close()

    worker = threading.Thread(target=accept_once, name="test-tcp-server", daemon=True)
    worker.start()
    try:
        yield port
    finally:
        stopped.set()
        server.close()
        worker.join(timeout=1)


@contextmanager
def udp_echo_server() -> Iterator[int]:
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    server.settimeout(0.2)
    port = server.getsockname()[1]
    stopped = threading.Event()

    def echo_once() -> None:
        while not stopped.is_set():
            try:
                payload, address = server.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                return
            server.sendto(b"probe-response", address)

    worker = threading.Thread(target=echo_once, name="test-udp-server", daemon=True)
    worker.start()
    try:
        yield port
    finally:
        stopped.set()
        server.close()
        worker.join(timeout=1)


def test_probe_tcp_node_reports_latency() -> None:
    with tcp_server() as port:
        outcome = node_connectivity.probe_node(
            protocol="vless",
            server="127.0.0.1",
            port=port,
            params={"uuid": "not-used"},
            timeout=1.0,
        )

    assert outcome.available is True
    assert outcome.status == node_connectivity.STATUS_AVAILABLE
    assert outcome.method == node_connectivity.METHOD_TCP
    assert outcome.latency_ms is not None
    assert outcome.latency_ms >= 0


def test_probe_closed_tcp_port_is_unavailable() -> None:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()

    outcome = node_connectivity.probe_node(
        protocol="trojan", server="127.0.0.1", port=port, params={}, timeout=1.0
    )

    assert outcome.available is False
    assert outcome.latency_ms is None
    assert outcome.status in {
        node_connectivity.STATUS_REFUSED,
        node_connectivity.STATUS_TIMEOUT,
        node_connectivity.STATUS_UNREACHABLE,
    }


def test_probe_dns_error(monkeypatch) -> None:
    def fail(*_args, **_kwargs):
        raise socket.gaierror("not found")

    monkeypatch.setattr(node_connectivity.socket, "getaddrinfo", fail)
    outcome = node_connectivity.probe_node(
        protocol="vless", server="missing.invalid", port=443, params={}, timeout=0.5
    )

    assert outcome.available is False
    assert outcome.status == node_connectivity.STATUS_DNS_ERROR


def test_probe_hysteria2_uses_udp_response() -> None:
    with udp_echo_server() as port:
        outcome = node_connectivity.probe_node(
            protocol="hysteria2",
            server="127.0.0.1",
            port=port,
            params={"password": "not-used"},
            timeout=1.0,
        )

    assert outcome.available is True
    assert outcome.method == node_connectivity.METHOD_UDP_QUIC
    assert outcome.latency_ms is not None


def test_probe_tuic_uses_udp_response() -> None:
    with udp_echo_server() as port:
        outcome = node_connectivity.probe_node(
            protocol="tuic",
            server="127.0.0.1",
            port=port,
            params={"uuid": "id", "password": "pw"},
            timeout=1.0,
        )

    assert outcome.available is True
    assert outcome.method == node_connectivity.METHOD_UDP_QUIC
    assert outcome.latency_ms is not None


def test_probe_tuic_timeout_is_unknown() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]
    try:
        outcome = node_connectivity.probe_node(
            protocol="tuic",
            server="127.0.0.1",
            port=port,
            params={"uuid": "id", "password": "pw"},
            timeout=0.2,
        )
    finally:
        server.close()

    assert outcome.available is None
    assert outcome.status == node_connectivity.STATUS_UNKNOWN


def test_probe_hysteria2_with_obfs_timeout_is_unknown() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]
    try:
        outcome = node_connectivity.probe_node(
            protocol="hysteria2",
            server="127.0.0.1",
            port=port,
            params={"obfs": "salamander"},
            timeout=0.2,
        )
    finally:
        server.close()

    assert outcome.available is None
    assert outcome.status == node_connectivity.STATUS_UNKNOWN


def _create_node(client: TestClient) -> int:
    response = client.post(
        "/api/nodes",
        json={
            "name": "连通性测试节点",
            "protocol": "vless",
            "server": "node.example.com",
            "port": 443,
            "params": {"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"},
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def test_connectivity_api_returns_results(client: TestClient, monkeypatch) -> None:
    node_id = _create_node(client)

    def fake_probe(nodes, *, timeout, concurrency):
        assert timeout > 0
        assert concurrency >= 1
        return {
            nodes[0].id: ConnectivityOutcome(
                True,
                node_connectivity.STATUS_AVAILABLE,
                23,
                node_connectivity.METHOD_TCP,
            )
        }

    monkeypatch.setattr(node_connectivity, "probe_nodes", fake_probe)
    response = client.post("/api/nodes/connectivity", json={"node_ids": [node_id]})

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["note"]
    assert body["results"] == [
        {
            "node_id": node_id,
            "available": True,
            "status": "available",
            "latency_ms": 23,
            "method": "tcp",
                "source": "server",
            "detail": None,
            "checked_at": body["results"][0]["checked_at"],
        }
    ]


def test_connectivity_api_rejects_missing_node_and_empty_batch(client: TestClient) -> None:
    response = client.post("/api/nodes/connectivity", json={"node_ids": [999999]})
    assert response.status_code == 404

    response = client.post("/api/nodes/connectivity", json={"node_ids": []})
    assert response.status_code == 422

    response = client.post("/api/nodes/connectivity", json={"node_ids": list(range(1, 102))})
    assert response.status_code == 422
