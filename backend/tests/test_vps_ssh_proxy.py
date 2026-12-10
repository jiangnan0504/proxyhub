"""SSH 本地代理握手与 Paramiko 接入测试。"""

from __future__ import annotations

from collections import deque

import pytest

from app.services.vps import ssh as vps_ssh


class ScriptedSocket:
    def __init__(self, responses: list[bytes]) -> None:
        self.responses = deque(responses)
        self.current = b""
        self.sent: list[bytes] = []
        self.timeouts: list[float | None] = []
        self.closed = False

    def settimeout(self, value: float | None) -> None:
        self.timeouts.append(value)

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def recv(self, size: int) -> bytes:
        if not self.current:
            if not self.responses:
                return b""
            self.current = self.responses.popleft()
        chunk = self.current[:size]
        self.current = self.current[size:]
        return chunk

    def close(self) -> None:
        self.closed = True


def _install_socket(monkeypatch, scripted: ScriptedSocket) -> None:
    monkeypatch.setattr(vps_ssh.socket, "create_connection", lambda *_args, **_kwargs: scripted)


def test_socks5_proxy_uses_remote_dns_and_username_password(monkeypatch) -> None:
    scripted = ScriptedSocket(
        [
            b"\x05\x02",
            b"\x01\x00",
            b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00",
        ]
    )
    _install_socket(monkeypatch, scripted)
    proxy = vps_ssh.SshProxy(
        kind="socks5",
        host="proxy.local",
        port=1080,
        username="alice",
        password="secret",
    )

    opened = vps_ssh._open_proxy_socket(proxy, "edge.example.com", 22, 5.0)

    assert opened is scripted
    assert scripted.sent[0] == b"\x05\x02\x00\x02"
    assert scripted.sent[1] == b"\x01\x05alice\x06secret"
    assert scripted.sent[2] == b"\x05\x01\x00\x03\x10edge.example.com\x00\x16"
    assert scripted.timeouts[-1] is None


def test_socks5_proxy_without_auth(monkeypatch) -> None:
    scripted = ScriptedSocket(
        [b"\x05\x00", b"\x05\x00\x00\x04" + (b"\x00" * 16) + b"\x00\x00"]
    )
    _install_socket(monkeypatch, scripted)
    proxy = vps_ssh.SshProxy(kind="socks5", host="proxy.local", port=1080)

    vps_ssh._open_proxy_socket(proxy, "2001:db8::1", 22, 5.0)

    assert scripted.sent[0] == b"\x05\x01\x00"
    ipv6 = bytes.fromhex("20010db8000000000000000000000001")
    assert scripted.sent[1] == b"\x05\x01\x00\x04" + ipv6 + b"\x00\x16"


def test_http_connect_proxy_builds_basic_auth(monkeypatch) -> None:
    scripted = ScriptedSocket([b"HTTP/1.1 200 Connection established\r\n\r\n"])
    _install_socket(monkeypatch, scripted)
    proxy = vps_ssh.SshProxy(
        kind="http",
        host="proxy.local",
        port=8080,
        username="alice",
        password="secret",
    )

    vps_ssh._open_proxy_socket(proxy, "edge.example.com", 22, 5.0)

    request = scripted.sent[0]
    assert request.startswith(b"CONNECT edge.example.com:22 HTTP/1.1\r\n")
    assert b"Host: edge.example.com:22\r\n" in request
    assert b"Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n" in request


def test_http_connect_proxy_rejects_non_200(monkeypatch) -> None:
    scripted = ScriptedSocket([b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"])
    _install_socket(monkeypatch, scripted)
    proxy = vps_ssh.SshProxy(kind="http", host="proxy.local", port=8080)

    with pytest.raises(vps_ssh.SshConnectionError, match="407"):
        vps_ssh._open_proxy_socket(proxy, "edge.example.com", 22, 5.0)
    assert scripted.closed is True


def test_paramiko_connect_passes_proxy_socket(monkeypatch) -> None:
    proxy_socket = object()
    monkeypatch.setattr(
        vps_ssh,
        "_open_proxy_socket",
        lambda *_args, **_kwargs: proxy_socket,
    )

    class DummyKey:
        def get_name(self) -> str:
            return "ssh-ed25519"

    class DummyTransport:
        def get_remote_server_key(self):
            return DummyKey()

    class DummyClient:
        def __init__(self) -> None:
            self.connect_kwargs: dict | None = None

        def set_missing_host_key_policy(self, _policy) -> None:
            return None

        def connect(self, **kwargs) -> None:
            self.connect_kwargs = kwargs

        def get_transport(self) -> DummyTransport:
            return DummyTransport()

        def close(self) -> None:
            return None

    dummy = DummyClient()
    monkeypatch.setattr(vps_ssh.paramiko, "SSHClient", lambda: dummy)
    monkeypatch.setattr(vps_ssh, "fingerprint_of", lambda _key: "SHA256:test")
    target = vps_ssh.SshTarget(
        host="edge.example.com",
        port=22,
        username="root",
        password="password",
        proxy=vps_ssh.SshProxy(kind="socks5", host="proxy.local", port=1080),
    )

    session = vps_ssh.ParamikoSession.connect(target, None)

    assert session.host_key_fingerprint == "SHA256:test"
    assert dummy.connect_kwargs is not None
    assert dummy.connect_kwargs["sock"] is proxy_socket
    assert dummy.connect_kwargs["hostname"] == "edge.example.com"
