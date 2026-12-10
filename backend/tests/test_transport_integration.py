"""真实 HTTP 传输层集成测试（本机回环、受控测试服务器）。

本文件只验证"已通过 SSRF 校验之后"的传输实现（``default_transport``）：
直接构造 ``ResolvedTarget`` 指向 127.0.0.1 上的临时 HTTP 服务。

分层说明：
* 正式抓取流程 ``SubscriptionFetcher.fetch`` 仍然必须先通过
  ``url_safety.validate_public_url``，其公网目标校验由 tests/test_ssrf_guard.py 覆盖。
* 本文件不会、也不可能让正式流程绕过公网校验 —— 它只调用传输层函数本身。
* 测试内容全部是固定、无敏感信息的虚构文本，不访问任何外部服务。
"""

from __future__ import annotations

import datetime as dt
import http.server
import ipaddress
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.services import subscription_fetcher
from app.services.subscription_fetcher import (
    TOTAL_TIMEOUT_MESSAGE,
    FetchError,
    FetchOptions,
    SubscriptionFetcher,
    _host_header,
    default_transport,
)
from app.services.url_safety import ResolvedTarget

TEST_BODY = "plain-text-subscription-body"
TEST_TOKEN = "test-token-not-a-real-credential"


class _Handler(http.server.BaseHTTPRequestHandler):
    """按 server.state["behavior"] 返回固定内容的测试用 HTTP 处理器。"""

    protocol_version = "HTTP/1.1"
    server_version = "ProxyHubTestServer"

    def log_message(self, *args: object) -> None:  # 静默，避免污染测试输出
        return

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler 约定
        state = self.server.state  # type: ignore[attr-defined]
        state["requests"].append(
            {
                "path": self.path,
                "host": self.headers.get("Host"),
                "connection": self.headers.get("Connection"),
                "accept_encoding": self.headers.get("Accept-Encoding"),
                "user_agent": self.headers.get("User-Agent"),
            }
        )
        behavior = state["behavior"]

        if behavior == "close_without_response":
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.connection.close()
            return

        if behavior == "never_respond":
            time.sleep(float(state["hang_seconds"]))
            self.close_connection = True
            return

        if behavior == "trickle":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(int(state["trickle_total"])))
            self.end_headers()
            sent = 0
            try:
                while sent < int(state["trickle_total"]):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    sent += 1
                    time.sleep(float(state["trickle_interval"]))
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            self.close_connection = True
            return

        body = str(state["body"]).encode("utf-8")
        self.send_response(int(state["status"]))
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("X-Test-Header", "proxyhub")
        if state.get("response_connection"):
            self.send_header("Connection", str(state["response_connection"]))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def http_server() -> Iterator:
    """启动只监听 127.0.0.1 的临时 HTTP 服务，测试结束后关闭。"""
    started: list[tuple[http.server.ThreadingHTTPServer, threading.Thread]] = []

    def start(*, behavior: str = "ok", **overrides: object):
        state: dict[str, object] = {
            "behavior": behavior,
            "requests": [],
            "status": 200,
            "body": TEST_BODY,
            "response_connection": None,
            "hang_seconds": 5.0,
            "trickle_total": 200_000,
            "trickle_interval": 0.02,
        }
        state.update(overrides)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        server.state = state  # type: ignore[attr-defined]
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        started.append((server, thread))
        return server, state

    try:
        yield start
    finally:
        for server, thread in started:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


@pytest.fixture(scope="module")
def tls_certificate(tmp_path_factory) -> tuple[Path, Path]:
    """生成仅用于本机 HTTPS 测试的自签名证书。"""
    cert_dir = tmp_path_factory.mktemp("proxyhub-tls")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = cert_dir / "cert.pem"
    key_path = cert_dir / "key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@pytest.fixture
def https_server(tls_certificate: tuple[Path, Path]) -> Iterator:
    """启动只监听 127.0.0.1 的临时 HTTPS 服务。"""
    started: list[tuple[http.server.ThreadingHTTPServer, threading.Thread]] = []

    def start(*, behavior: str = "ok", **overrides: object):
        state: dict[str, object] = {
            "behavior": behavior,
            "requests": [],
            "status": 200,
            "body": TEST_BODY,
            "response_connection": None,
            "hang_seconds": 5.0,
            "trickle_total": 200_000,
            "trickle_interval": 0.02,
        }
        state.update(overrides)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        server.state = state  # type: ignore[attr-defined]
        server.daemon_threads = True
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(tls_certificate[0]), keyfile=str(tls_certificate[1]))
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        started.append((server, thread))
        return server, state

    try:
        yield start
    finally:
        for server, thread in started:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


def make_target(port: int, *, scheme: str = "http", host: str = "127.0.0.1", path: str = "/sub", query: str = "") -> ResolvedTarget:
    request_target = path if not query else f"{path}?{query}"
    return ResolvedTarget(
        url=f"{scheme}://{host}:{port}{request_target}",
        scheme=scheme,
        host=host,
        port=port,
        request_target=request_target,
        resolved_ips=("127.0.0.1",),
        is_ip_literal=True,
    )


def make_options(**overrides: object) -> FetchOptions:
    options = {
        "connect_timeout": 3.0,
        "read_timeout": 3.0,
        "total_timeout": 10.0,
        "max_bytes": 1024 * 1024,
    }
    options.update(overrides)
    return FetchOptions(**options)  # type: ignore[arg-type]


def free_closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


# --------------------------------------------------------------------------- #
# 正常路径
# --------------------------------------------------------------------------- #

def test_reads_status_headers_and_body_over_real_socket(http_server) -> None:
    server, state = http_server()
    target = make_target(server.server_address[1], path="/api/sub", query=f"token={TEST_TOKEN}")

    response = default_transport(target, make_options())

    assert response.status == 200
    assert response.truncated is False
    assert response.body == TEST_BODY.encode("utf-8")
    assert response.headers["content-type"].startswith("text/plain")
    assert response.headers["x-test-header"] == "proxyhub"

    request = state["requests"][0]
    assert request["path"] == f"/api/sub?token={TEST_TOKEN}"
    assert request["host"] == f"127.0.0.1:{target.port}"
    assert request["connection"] == "close"
    assert request["accept_encoding"] == "identity"
    assert request["user_agent"] == make_options().user_agent


def test_host_header_uses_default_port_only_when_needed() -> None:
    assert _host_header(make_target(80, scheme="http")) == "127.0.0.1"
    assert _host_header(make_target(443, scheme="https")) == "127.0.0.1"
    assert _host_header(make_target(8443, scheme="https")) == "127.0.0.1:8443"
    ipv6 = ResolvedTarget(
        url="https://[::1]:8443/sub",
        scheme="https",
        host="::1",
        port=8443,
        request_target="/sub",
        resolved_ips=("::1",),
        is_ip_literal=True,
    )
    assert _host_header(ipv6) == "[::1]:8443"


def test_non_200_status_is_returned_without_raising(http_server) -> None:
    server, _ = http_server(status=404, body="not found")
    fetcher = SubscriptionFetcher(options=make_options(), transport=default_transport)
    target = make_target(server.server_address[1])

    response = fetcher._request(target)

    assert response.status == 404
    assert response.body == b"not found"


def test_connection_close_response_header_does_not_break_body_read(http_server) -> None:
    """服务器回显 Connection: close 时仍应正常读取响应体。

    这是真实订阅服务器常见行为。http.client 会在 getresponse() 中提前关闭
    连接对象；传输层不能随后继续对已关闭的 socket 设置超时。
    """
    server, _ = http_server(response_connection="close")

    response = default_transport(make_target(server.server_address[1]), make_options())

    assert response.status == 200
    assert response.body == TEST_BODY.encode("utf-8")


def test_reads_https_status_headers_and_body_over_real_socket(
    tls_certificate: tuple[Path, Path], https_server, monkeypatch
) -> None:
    """HTTPS 正常路径必须真实完成 TLS 握手、请求和响应读取。"""
    trusted_context = ssl.create_default_context(cafile=str(tls_certificate[0]))
    monkeypatch.setattr(subscription_fetcher.ssl, "create_default_context", lambda: trusted_context)
    server, state = https_server(response_connection="close")
    target = make_target(server.server_address[1], scheme="https", path="/api/sub")

    response = default_transport(target, make_options())

    assert response.status == 200
    assert response.body == TEST_BODY.encode("utf-8")
    assert response.headers["x-test-header"] == "proxyhub"
    request = state["requests"][0]
    assert request["host"] == f"127.0.0.1:{target.port}"
    assert request["connection"] == "close"


def test_https_repeated_requests_use_independent_sockets(
    tls_certificate: tuple[Path, Path], https_server, monkeypatch
) -> None:
    trusted_context = ssl.create_default_context(cafile=str(tls_certificate[0]))
    monkeypatch.setattr(subscription_fetcher.ssl, "create_default_context", lambda: trusted_context)
    server, state = https_server(response_connection="close")
    target = make_target(server.server_address[1], scheme="https")

    first = default_transport(target, make_options())
    second = default_transport(target, make_options())

    assert first.body == second.body == TEST_BODY.encode("utf-8")
    assert len(state["requests"]) == 2


def test_body_over_limit_is_marked_truncated(http_server) -> None:
    server, _ = http_server(body="x" * 4096)
    target = make_target(server.server_address[1])

    response = default_transport(target, make_options(max_bytes=512))

    assert response.truncated is True
    assert len(response.body) == 512


# --------------------------------------------------------------------------- #
# 失败路径
# --------------------------------------------------------------------------- #

def test_remote_close_without_response_maps_to_network_error(http_server) -> None:
    server, _ = http_server(behavior="close_without_response")
    fetcher = SubscriptionFetcher(options=make_options(), transport=default_transport)

    with pytest.raises(FetchError) as excinfo:
        fetcher._request(make_target(server.server_address[1]))

    assert excinfo.value.code == "network"


def test_unreachable_target_is_reported_as_connection_failure() -> None:
    """连不上时必须是"可理解的失败"，并受 connect_timeout 约束。

    说明：本机（Windows + 沙箱）对回环已关闭端口不回 RST 而是丢弃 SYN，
    因此这里观察到的是连接超时而不是连接被拒。两种情况都属于连接失败，
    真正的 ``OSError → network`` 映射由 ``close_without_response`` 用例覆盖。
    """
    fetcher = SubscriptionFetcher(options=make_options(connect_timeout=1.0, total_timeout=5.0), transport=default_transport)

    started = time.monotonic()
    with pytest.raises(FetchError) as excinfo:
        fetcher._request(make_target(free_closed_port()))
    elapsed = time.monotonic() - started

    assert excinfo.value.code in {"network", "timeout"}
    assert elapsed < 4.0


def test_read_timeout_maps_to_timeout_error(http_server) -> None:
    server, _ = http_server(behavior="never_respond", hang_seconds=5.0)
    fetcher = SubscriptionFetcher(
        options=make_options(connect_timeout=1.0, read_timeout=0.5, total_timeout=10.0),
        transport=default_transport,
    )

    with pytest.raises(FetchError) as excinfo:
        fetcher._request(make_target(server.server_address[1]))

    assert excinfo.value.code == "timeout"


def test_https_to_plain_http_server_maps_to_tls_error(http_server) -> None:
    """正式环境不关闭证书校验，因此这里只验证"握手失败被正确归类"。"""
    server, _ = http_server()
    fetcher = SubscriptionFetcher(options=make_options(), transport=default_transport)

    with pytest.raises(FetchError) as excinfo:
        fetcher._request(make_target(server.server_address[1], scheme="https"))

    assert excinfo.value.code == "tls"


# --------------------------------------------------------------------------- #
# 总时长预算（含慢速持续发送）
# --------------------------------------------------------------------------- #

def test_total_deadline_stops_slow_trickle_response(http_server, monkeypatch) -> None:
    server, _ = http_server(
        behavior="trickle",
        trickle_total=200_000,
        trickle_interval=0.02,
    )
    recorded: list[socket.socket] = []
    create_connection = socket.create_connection

    def recording_create_connection(*args: object, **kwargs: object) -> socket.socket:
        sock = create_connection(*args, **kwargs)  # type: ignore[arg-type]
        recorded.append(sock)
        return sock

    monkeypatch.setattr(subscription_fetcher.socket, "create_connection", recording_create_connection)

    fetcher = SubscriptionFetcher(
        options=make_options(connect_timeout=2.0, read_timeout=10.0, total_timeout=1.0),
        transport=default_transport,
    )
    started = time.monotonic()
    with pytest.raises(FetchError) as excinfo:
        fetcher._request(make_target(server.server_address[1]))
    elapsed = time.monotonic() - started

    assert excinfo.value.code == "timeout"
    assert excinfo.value.message == TOTAL_TIMEOUT_MESSAGE
    # 如果没有总预算，这里会因为 read_timeout=10s / 服务端持续发送而长时间阻塞
    assert elapsed < 5.0
    # 超时后连接必须被关闭
    assert recorded, "未记录到真实 socket"
    assert all(sock.fileno() == -1 for sock in recorded)


def test_socket_is_released_after_success_and_failure(http_server, monkeypatch) -> None:
    ok_server, _ = http_server()
    broken_server, _ = http_server(behavior="close_without_response")
    recorded: list[socket.socket] = []
    create_connection = socket.create_connection

    def recording_create_connection(*args: object, **kwargs: object) -> socket.socket:
        sock = create_connection(*args, **kwargs)  # type: ignore[arg-type]
        recorded.append(sock)
        return sock

    monkeypatch.setattr(subscription_fetcher.socket, "create_connection", recording_create_connection)

    options = make_options(connect_timeout=1.0)
    assert default_transport(make_target(ok_server.server_address[1]), options).status == 200

    # 连接成功但响应异常：socket 同样必须释放
    with pytest.raises(OSError):
        default_transport(make_target(broken_server.server_address[1]), options)

    assert len(recorded) >= 2
    assert all(sock.fileno() == -1 for sock in recorded), "socket 未释放"


def test_socket_is_released_when_connection_fails(monkeypatch) -> None:
    recorded: list[socket.socket] = []
    real_socket = socket.socket

    class RecordingSocket(real_socket):  # type: ignore[misc]
        def connect(self, *args: object, **kwargs: object) -> None:
            recorded.append(self)
            super().connect(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(subscription_fetcher.socket, "socket", RecordingSocket)

    with pytest.raises(FetchError):
        SubscriptionFetcher(
            options=make_options(connect_timeout=1.0, total_timeout=5.0),
            transport=default_transport,
        )._request(make_target(free_closed_port()))

    assert recorded and all(sock.fileno() == -1 for sock in recorded), "连接失败后 socket 未释放"
