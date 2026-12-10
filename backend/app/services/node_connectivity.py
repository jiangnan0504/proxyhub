"""节点端口连通性探测。

这里的“可用”只表示从后端所在网络能连上节点的服务器端口，**不代表**
节点凭据有效、代理协议握手成功或能实际转发流量。探测过程不会读取或发送
``params`` 中的 UUID / 密码等凭据。

* 常规协议：完成 TCP 三次握手并测量耗时。
* Hysteria2 / TUIC：基于 QUIC（UDP），发送一个带未知版本的探测包，等待服务器的
  Version Negotiation 响应。启用 Salamander 混淆或端口跳跃时，服务器可能
  不响应普通探测包，因此只能返回“无法确认”，而不是误判为不可用。
"""

from __future__ import annotations

import logging
import secrets
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any

from app.models.node import Node, ProxyProtocol

logger = logging.getLogger(__name__)

STATUS_AVAILABLE = "available"
STATUS_TIMEOUT = "timeout"
STATUS_REFUSED = "refused"
STATUS_UNREACHABLE = "unreachable"
STATUS_DNS_ERROR = "dns_error"
STATUS_UNKNOWN = "unknown"
STATUS_ERROR = "error"

METHOD_TCP = "tcp"
METHOD_UDP_QUIC = "udp_quic"

# QUIC 长包头 + 未知版本，用于触发服务器的 Version Negotiation 响应。
_QUIC_PROBE_VERSION = bytes.fromhex("faceb00c")
_QUIC_PROBE_PAYLOAD_BYTES = 1100


@dataclass(frozen=True)
class ConnectivityOutcome:
    """单个节点的探测结果。"""

    available: bool | None
    status: str
    latency_ms: int | None
    method: str
    detail: str | None = None


def _encode_varint(value: int) -> bytes:
    """按 RFC 9000 编码 QUIC varint。"""
    if value < 0x40:
        return bytes([value])
    if value < 0x4000:
        return (0x4000 | value).to_bytes(2, "big")
    if value < 0x40000000:
        return (0x80000000 | value).to_bytes(4, "big")
    return (0xC000000000000000 | value).to_bytes(8, "big")


def _build_quic_probe() -> bytes:
    """构造一个只用于触发版本协商的 QUIC 长包头探测包。"""
    destination_id = secrets.token_bytes(8)
    source_id = secrets.token_bytes(8)
    payload = secrets.token_bytes(_QUIC_PROBE_PAYLOAD_BYTES)

    header = (
        b"\xc3"
        + _QUIC_PROBE_VERSION
        + bytes([len(destination_id)])
        + destination_id
        + bytes([len(source_id)])
        + source_id
    )
    token = b"\x00"
    length = _encode_varint(len(payload) + 4)
    return header + token + length + secrets.token_bytes(4) + payload


def _failure_outcome(exc: OSError, method: str) -> ConnectivityOutcome:
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return ConnectivityOutcome(False, STATUS_TIMEOUT, None, method, "连接超时")
    if isinstance(exc, ConnectionRefusedError):
        return ConnectivityOutcome(False, STATUS_REFUSED, None, method, "连接被拒绝")

    code = getattr(exc, "winerror", None) or exc.errno
    if code in {104, 111, 10054, 10061}:
        return ConnectivityOutcome(False, STATUS_REFUSED, None, method, "连接被拒绝")
    if code in {110, 10060}:
        return ConnectivityOutcome(False, STATUS_TIMEOUT, None, method, "连接超时")
    if code in {101, 113, 10051, 10065}:
        return ConnectivityOutcome(False, STATUS_UNREACHABLE, None, method, "网络不可达")
    return ConnectivityOutcome(False, STATUS_ERROR, None, method, "探测失败")


def _probe_address(
    address: tuple[Any, ...],
    *,
    socktype: int,
    deadline: float,
    started_at: float,
    method: str,
    uncertain_on_timeout: bool,
) -> ConnectivityOutcome:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return ConnectivityOutcome(False, STATUS_TIMEOUT, None, method, "连接超时")

    family, type_, proto, _canonical_name, sockaddr = address
    try:
        with socket.socket(family, type_ or socktype, proto) as sock:
            sock.settimeout(remaining)
            sock.connect(sockaddr)

            if socktype == socket.SOCK_STREAM:
                latency = max(0, round((time.monotonic() - started_at) * 1000))
                return ConnectivityOutcome(True, STATUS_AVAILABLE, latency, method)

            # UDP 没有握手：发送 QUIC 探测包，收到任意回包即视为端口可达。
            sock.send(_build_quic_probe())
            sock.recv(2048)
            latency = max(0, round((time.monotonic() - started_at) * 1000))
            return ConnectivityOutcome(True, STATUS_AVAILABLE, latency, method)
    except (socket.timeout, TimeoutError):
        if uncertain_on_timeout:
            return ConnectivityOutcome(
                None,
                STATUS_UNKNOWN,
                None,
                method,
                "UDP 探测无响应；QUIC 服务可能不响应普通探测包，无法确认可用性",
            )
        return ConnectivityOutcome(False, STATUS_TIMEOUT, None, method, "连接超时")
    except OSError as exc:
        return _failure_outcome(exc, method)


def probe_node(
    *,
    protocol: str,
    server: str,
    port: int,
    params: dict[str, Any] | None = None,
    timeout: float = 3.0,
) -> ConnectivityOutcome:
    """探测单个节点的服务器端口，返回延迟与可用性。"""
    timeout = max(0.1, float(timeout))
    method = (
        METHOD_UDP_QUIC
        if protocol in {ProxyProtocol.hysteria2.value, ProxyProtocol.tuic.value}
        else METHOD_TCP
    )
    socktype = socket.SOCK_DGRAM if method == METHOD_UDP_QUIC else socket.SOCK_STREAM
    started_at = time.monotonic()
    deadline = started_at + timeout

    try:
        addresses = socket.getaddrinfo(server, port, type=socktype)
    except socket.gaierror:
        return ConnectivityOutcome(False, STATUS_DNS_ERROR, None, method, "域名解析失败")
    except OSError as exc:
        return _failure_outcome(exc, method)

    if not addresses:
        return ConnectivityOutcome(False, STATUS_DNS_ERROR, None, method, "没有解析到可用地址")

    # 去重，避免同一个地址因协议别名被重复探测
    unique_addresses: list[tuple[Any, ...]] = []
    seen: set[tuple[Any, ...]] = set()
    for address in addresses:
        key = (address[0], address[1], address[4])
        if key not in seen:
            seen.add(key)
            unique_addresses.append(address)

    params = params or {}
    uncertain_on_timeout = protocol == ProxyProtocol.tuic.value or (
        protocol == ProxyProtocol.hysteria2.value and bool(params.get("obfs") or params.get("ports"))
    )

    last_outcome: ConnectivityOutcome | None = None
    total = len(unique_addresses)
    for index, address in enumerate(unique_addresses):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        # 平均分配剩余预算，避免第一个 IPv6 地址不可达时耗光全部时间
        outcome = _probe_address(
            address,
            socktype=socktype,
            deadline=time.monotonic() + max(0.1, remaining / (total - index)),
            started_at=started_at,
            method=method,
            uncertain_on_timeout=uncertain_on_timeout,
        )
        if outcome.available:
            return outcome
        last_outcome = outcome

    return last_outcome or ConnectivityOutcome(False, STATUS_TIMEOUT, None, method, "连接超时")


def probe_nodes(
    nodes: list[Node],
    *,
    timeout: float,
    concurrency: int,
) -> dict[int, ConnectivityOutcome]:
    """并发探测多个节点，返回 ``node_id -> outcome``。"""
    if not nodes:
        return {}

    workers = max(1, min(int(concurrency), len(nodes)))
    outcomes: dict[int, ConnectivityOutcome] = {}
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="node-probe") as executor:
        futures = {
            executor.submit(
                probe_node,
                protocol=node.protocol,
                server=node.server,
                port=node.port,
                params=dict(node.params or {}),
                timeout=timeout,
            ): node.id
            for node in nodes
        }
        for future in as_completed(futures):
            node_id = futures[future]
            try:
                outcomes[node_id] = future.result()
            except Exception:  # noqa: BLE001 - 单个节点异常不能影响整批
                logger.warning("节点连通性探测异常（node_id=%s）", node_id)
                outcomes[node_id] = ConnectivityOutcome(
                    False, STATUS_ERROR, None, METHOD_TCP, "探测失败"
                )
    return outcomes
