"""SSH 本地端口隧道测试。

用本地 echo 服务替换远端面板，验证 ``LocalTunnel`` 能真正绑定本地端口、
通过 ``direct-tcpip`` 通道双向转发，并可正常关闭。不会访问真实 SSH 服务。
"""

from __future__ import annotations

import socket
import threading

from app.services.vps.ssh import LocalTunnel


class _FakeChannel:
    def __init__(self, conn: socket.socket) -> None:
        self._conn = conn

    def recv(self, nbytes: int) -> bytes:
        return self._conn.recv(nbytes)

    def sendall(self, data: bytes) -> None:
        self._conn.sendall(data)

    def shutdown_write(self) -> None:
        try:
            self._conn.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def close(self) -> None:
        self._conn.close()


class _FakeTransport:
    """把 ``direct-tcpip`` 请求直接连到本地 echo 服务。"""

    def __init__(self, echo_port: int) -> None:
        self.echo_port = echo_port
        self.calls: list[tuple[str, tuple[str, int], tuple[str, int]]] = []

    def open_channel(self, kind, dest, src, timeout=None):  # noqa: ANN001, ANN201
        self.calls.append((kind, dest, src))
        return _FakeChannel(socket.create_connection(("127.0.0.1", self.echo_port), timeout=5))


def _start_echo_server() -> tuple[socket.socket, int, threading.Thread]:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(5.0)
    port = int(server.getsockname()[1])

    def serve() -> None:
        try:
            conn, _peer = server.accept()
        except OSError:
            return
        with conn:
            data = conn.recv(1024)
            conn.sendall(data)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return server, port, thread


def test_local_tunnel_forwards_bytes() -> None:
    server, echo_port, thread = _start_echo_server()
    transport = _FakeTransport(echo_port)
    tunnel = LocalTunnel(transport, ("127.0.0.1", echo_port))
    try:
        assert 0 < tunnel.port < 65536
        with socket.create_connection(("127.0.0.1", tunnel.port), timeout=5) as client:
            client.sendall(b"ping")
            assert client.recv(4) == b"ping"
    finally:
        tunnel.close()
        server.close()
        thread.join(timeout=2)

    assert transport.calls
    kind, dest, _src = transport.calls[0]
    assert kind == "direct-tcpip"
    assert dest == ("127.0.0.1", echo_port)
