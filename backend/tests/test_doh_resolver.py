"""DoH 解析与订阅抓取解析链路的测试。

* 用本地回环 HTTP 服务模拟 RFC 8484 的 DoH 响应（正式环境只允许 https），
  验证真实 socket 收发、状态码、响应体上限与超时；
* 同时验证 SSRF 策略没有被放宽：DoH 返回 fake-IP（198.18.0.0/15）时仍然拒绝。
"""

from __future__ import annotations

import socket
import struct
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.services.doh_resolver import (
    DohConfig,
    DohError,
    DohResolver,
    build_resolver,
    parse_doh_url,
    parse_response,
)
from app.services.subscription_fetcher import (
    FetchOptions,
    RawResponse,
    SubscriptionFetcher,
)
from app.services.url_safety import UnsafeUrlError, default_resolver, validate_public_url

PUBLIC_IPV4 = "93.184.216.34"
PUBLIC_IPV6 = "2001:4860:4860::8888"
FAKE_IP = "198.18.146.13"


@dataclass
class DohBehaviour:
    """本地测试 DoH 服务的行为。"""

    answers: dict[int, list[str]] = field(default_factory=dict)
    rcode: int = 0
    rcode_by_type: dict[int, int] = field(default_factory=dict)
    status: int = 200
    delay: float = 0.0
    raw_body: bytes | None = None
    truncate: bool = False


def _encode_name(name: str) -> bytes:
    encoded = bytearray()
    for label in name.rstrip(".").split("."):
        encoded.append(len(label))
        encoded += label.encode("ascii")
    encoded.append(0)
    return bytes(encoded)


def _encode_answer(ip: str) -> tuple[int, bytes]:
    if ":" in ip:
        return 28, socket.inet_pton(socket.AF_INET6, ip)
    return 1, socket.inet_aton(ip)


def _build_response(
    query_id: int,
    name: str,
    qtype: int,
    answers: list[tuple[int, bytes]],
    *,
    rcode: int = 0,
    truncate: bool = False,
) -> bytes:
    flags = 0x8180 | rcode | (0x0200 if truncate else 0)
    header = struct.pack("!HHHHHH", query_id, flags, 1, len(answers), 0, 0)
    question = _encode_name(name) + struct.pack("!HH", qtype, 1)
    records = b""
    for record_type, rdata in answers:
        # 用压缩指针指向 question 中的域名（偏移 0x0c），顺带覆盖解析器的指针处理
        records += b"\xc0\x0c" + struct.pack("!HHIH", record_type, 1, 60, len(rdata)) + rdata
    return header + question + records


def _parse_query(payload: bytes) -> tuple[int, str, int]:
    query_id, flags, question_count = struct.unpack("!HHH", payload[:6])
    assert flags & 0x0100, "测试服务器只处理递归查询"
    assert question_count == 1

    offset = 12
    labels: list[str] = []
    while payload[offset]:  # name 以 0 结尾
        length = payload[offset]
        labels.append(payload[offset + 1 : offset + 1 + length].decode("ascii"))
        offset += 1 + length
    offset += 1
    qtype, qclass = struct.unpack("!HH", payload[offset : offset + 4])
    assert qclass == 1, "测试服务器只处理 IN 类查询"
    return query_id, ".".join(labels), qtype


class _DohHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler 的约定名
        behaviour: DohBehaviour = self.server.behaviour  # type: ignore[attr-defined]
        length = int(self.headers.get("content-length") or 0)
        raw = self.rfile.read(length)
        query_id, name, qtype = _parse_query(raw)

        assert self.headers.get("content-type") == "application/dns-message"
        assert self.headers.get("accept") == "application/dns-message"

        if behaviour.delay:
            time.sleep(behaviour.delay)

        if behaviour.raw_body is not None:
            payload = behaviour.raw_body
        else:
            answers = [_encode_answer(ip) for ip in behaviour.answers.get(qtype, [])]
            rcode = behaviour.rcode_by_type.get(qtype, behaviour.rcode)
            payload = _build_response(
                query_id, name, qtype, answers, rcode=rcode, truncate=behaviour.truncate
            )

        try:
            self.send_response(behaviour.status)
            self.send_header("Content-Type", "application/dns-message")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
        except OSError:
            # 客户端超时后主动断开时写回失败，属于预期情况
            pass
        finally:
            self.close_connection = True

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - 父类签名
        pass


@contextmanager
def doh_server(behaviour: DohBehaviour) -> Iterator[str]:
    """启动只监听回环地址的临时 DoH 服务，返回其地址。"""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _DohHandler)
    server.behaviour = behaviour  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        yield f"http://{host}:{port}/dns-query"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def make_resolver(url: str, **overrides: object) -> DohResolver:
    options: dict[str, object] = {"timeout": 2.0, **overrides}
    return DohResolver(DohConfig(url=url, **options))  # type: ignore[arg-type]


def test_resolver_returns_a_and_aaaa() -> None:
    behaviour = DohBehaviour(answers={1: [PUBLIC_IPV4], 28: [PUBLIC_IPV6]})
    with doh_server(behaviour) as url:
        resolver = make_resolver(url)
        assert resolver("sub.example.com", 443) == sorted([PUBLIC_IPV4, PUBLIC_IPV6])


def test_resolver_dedupes_repeated_answers() -> None:
    behaviour = DohBehaviour(answers={1: [PUBLIC_IPV4, PUBLIC_IPV4]})
    with doh_server(behaviour) as url:
        assert make_resolver(url)("sub.example.com", 443) == [PUBLIC_IPV4]


def test_fake_ip_from_doh_is_still_rejected_by_ssrf_guard() -> None:
    """复现 NAS 上的真实故障：DoH 返回 198.18.x.x（fake-IP），必须仍然拒绝。"""
    behaviour = DohBehaviour(answers={1: [FAKE_IP]})
    with doh_server(behaviour) as url:
        resolver = make_resolver(url)
        assert resolver("sub.example.com", 443) == [FAKE_IP]
        with pytest.raises(UnsafeUrlError) as excinfo:
            validate_public_url("https://sub.example.com/api/v1/client/subscribe", resolver=resolver)
        assert "非公网" in str(excinfo.value)


def test_doh_resolution_allows_public_target() -> None:
    behaviour = DohBehaviour(answers={1: [PUBLIC_IPV4]})
    with doh_server(behaviour) as url:
        target = validate_public_url(
            "https://sub.example.com/api/sub?token=x", resolver=make_resolver(url)
        )
    assert target.resolved_ips == (PUBLIC_IPV4,)
    assert target.port == 443


def test_nxdomain_for_aaaa_keeps_a_record() -> None:
    behaviour = DohBehaviour(answers={1: [PUBLIC_IPV4]}, rcode_by_type={28: 3})
    with doh_server(behaviour) as url:
        assert make_resolver(url)("sub.example.com", 443) == [PUBLIC_IPV4]


def test_nxdomain_for_all_types_falls_back_when_enabled() -> None:
    calls: list[tuple[str, int]] = []

    def fallback(host: str, port: int) -> list[str]:
        calls.append((host, port))
        return ["1.2.3.4"]

    behaviour = DohBehaviour(rcode=3)
    with doh_server(behaviour) as url:
        resolver = make_resolver(url, fallback=fallback)
        assert resolver("sub.example.com", 443) == ["1.2.3.4"]
    assert calls == [("sub.example.com", 443)]


def test_failure_without_fallback_raises() -> None:
    behaviour = DohBehaviour(rcode=3)
    with doh_server(behaviour) as url:
        with pytest.raises(DohError):
            make_resolver(url)("sub.example.com", 443)


def test_non_200_response_raises() -> None:
    behaviour = DohBehaviour(status=503, answers={1: [PUBLIC_IPV4]})
    with doh_server(behaviour) as url:
        with pytest.raises(DohError) as excinfo:
            make_resolver(url)("sub.example.com", 443)
    assert "HTTP 503" in str(excinfo.value)


def test_malformed_body_raises() -> None:
    behaviour = DohBehaviour(raw_body=b"\x00\x01\x02")
    with doh_server(behaviour) as url:
        with pytest.raises(DohError):
            make_resolver(url)("sub.example.com", 443)


def test_oversize_body_is_rejected() -> None:
    behaviour = DohBehaviour(raw_body=b"\x00" * 4096)
    with doh_server(behaviour) as url:
        with pytest.raises(DohError) as excinfo:
            make_resolver(url, max_bytes=64)("sub.example.com", 443)
    assert "大小上限" in str(excinfo.value)


def test_truncated_response_is_rejected() -> None:
    behaviour = DohBehaviour(answers={1: [PUBLIC_IPV4]}, truncate=True)
    with doh_server(behaviour) as url:
        with pytest.raises(DohError) as excinfo:
            make_resolver(url)("sub.example.com", 443)
    assert "截断" in str(excinfo.value)


def test_slow_response_hits_timeout() -> None:
    behaviour = DohBehaviour(answers={1: [PUBLIC_IPV4]}, delay=0.6)
    with doh_server(behaviour) as url:
        with pytest.raises(DohError) as excinfo:
            make_resolver(url, timeout=0.2)("sub.example.com", 443)
    assert "超时" in str(excinfo.value)


def test_parse_response_rejects_mismatched_id() -> None:
    payload = _build_response(0x1234, "sub.example.com", 1, [_encode_answer(PUBLIC_IPV4)])
    assert parse_response(payload, 0x1234)[0] == 0
    with pytest.raises(DohError):
        parse_response(payload, 0x4321)


def test_parse_doh_url_rules() -> None:
    assert parse_doh_url("https://223.5.5.5/dns-query").port == 443
    assert parse_doh_url("https://dns.example.com").path == "/dns-query"
    assert parse_doh_url("http://127.0.0.1:8053/dns-query").port == 8053
    assert parse_doh_url("http://[::1]:8053/resolve").host == "::1"

    for bad in (
        "http://dns.example.com/dns-query",
        "ftp://dns.example.com/dns-query",
        "https://user:pass@dns.example.com/dns-query",
        "https:///dns-query",
        "",
    ):
        with pytest.raises(ValueError):
            parse_doh_url(bad)


def test_settings_reject_unsafe_doh_url() -> None:
    with pytest.raises(ValidationError):
        Settings(doh_url="http://dns.example.com/dns-query")
    settings = Settings(doh_enabled=True, doh_url="https://223.5.5.5/dns-query")
    assert settings.doh_url == "https://223.5.5.5/dns-query"


def test_build_resolver_follows_settings() -> None:
    assert build_resolver(Settings(doh_enabled=False)) is default_resolver
    enabled = build_resolver(Settings(doh_enabled=True, doh_url="https://223.5.5.5/dns-query"))
    assert isinstance(enabled, DohResolver)


def test_fetcher_pins_ips_resolved_by_doh() -> None:
    class RecordingTransport:
        def __init__(self) -> None:
            self.targets = []

        def __call__(self, target, options):  # noqa: ANN001 - 测试桩
            self.targets.append(target)
            return RawResponse(status=200, headers={"content-type": "text/plain"}, body=b"dm1lc3M6Ly8=")

    behaviour = DohBehaviour(answers={1: [PUBLIC_IPV4]})
    transport = RecordingTransport()
    with doh_server(behaviour) as url:
        fetcher = SubscriptionFetcher(
            options=FetchOptions(),
            resolver=make_resolver(url),
            transport=transport,
        )
        result = fetcher.fetch("https://sub.example.com/api/sub")

    assert result.status_code == 200
    assert len(transport.targets) == 1
    assert transport.targets[0].resolved_ips == (PUBLIC_IPV4,)
    assert transport.targets[0].host == "sub.example.com"


def test_system_dns_status_requires_admin(anonymous_client) -> None:  # noqa: ANN001 - pytest 夹具
    assert anonymous_client.get("/api/system/dns").status_code == 401


def test_system_dns_status(client) -> None:  # noqa: ANN001 - pytest 夹具
    response = client.get("/api/system/dns")
    assert response.status_code == 200
    body = response.json()
    assert body["mode"] in ("doh", "system")
    assert "note" in body


def test_system_dns_lookup_rejects_ip_literal(client) -> None:  # noqa: ANN001 - pytest 夹具
    response = client.post("/api/system/dns/lookup", json={"host": "10.0.0.1"})
    assert response.status_code == 400


def test_system_dns_lookup_rejects_url(client) -> None:  # noqa: ANN001 - pytest 夹具
    response = client.post("/api/system/dns/lookup", json={"host": "https://sub.example.com/x"})
    assert response.status_code == 422


def test_system_dns_lookup_reports_fake_ip(client, monkeypatch) -> None:  # noqa: ANN001
    from app.api.routes import system as system_route

    monkeypatch.setattr(
        system_route, "build_resolver", lambda settings: lambda host, port: [FAKE_IP]
    )
    response = client.post("/api/system/dns/lookup", json={"host": "sub.example.com"})
    assert response.status_code == 200
    body = response.json()
    assert body["ips"] == [FAKE_IP]
    assert body["all_public"] is False
    assert "非公网" in (body["detail"] or "")
