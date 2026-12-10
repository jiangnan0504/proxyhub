"""VPS 管理接口测试。

SSH 与 3x-ui 面板调用全部用本地替身替换，不会访问真实服务器，
也不会写入真实凭据。
"""

from __future__ import annotations

import hashlib
import json
import queue
import socket
import time

import pytest
from sqlalchemy import text
from starlette.websockets import WebSocketDisconnect

from app.services.vps.errors import SshConnectionError

SSH_PASSWORD = "ssh-secret-password-123"
PANEL_PASSWORD = "Str0ngPanelPass!"
PANEL_USER = "admin"


class FakeShellChannel:
    """交互式 Shell 通道替身：可注入输出、记录输入与尺寸变化。"""

    def __init__(self) -> None:
        self.closed = False
        self.sent = bytearray()
        self.resizes: list[tuple[int, int]] = []
        self._outgoing: "queue.Queue[bytes | None]" = queue.Queue()

    def feed(self, data: bytes) -> None:
        self._outgoing.put(data)

    def finish(self) -> None:
        self.closed = True
        self._outgoing.put(None)

    def recv(self, nbytes: int) -> bytes:
        try:
            item = self._outgoing.get(timeout=0.02)
        except queue.Empty as exc:
            raise socket.timeout("no data") from exc
        if item is None:
            self.closed = True
            return b""
        return item

    def send(self, data: bytes) -> int:
        self.sent.extend(data)
        if b"exit" in data:
            self.feed(b"bye\r\n")
            self.finish()
        return len(data)

    def resize_pty(self, width: int = 80, height: int = 24) -> None:
        self.resizes.append((width, height))

    def recv_exit_status(self) -> int:
        return 0

    def exit_status_ready(self) -> bool:
        return self.closed

    def close(self) -> None:
        self.finish()


class FakeSshSession:
    """最小 SSH 会话替身。"""

    def __init__(
        self,
        fingerprint: str = "SHA256:test-fingerprint",
        *,
        command_stdout: str = "",
        command_stderr: str = "",
        command_exit: int = 0,
    ) -> None:
        self.host_key_fingerprint = fingerprint
        self.host_key_algorithm = "ssh-ed25519"
        self.commands: list[str] = []
        self.run_kwargs: list[dict[str, object]] = []
        self.uploads: list[tuple[bytes, str, int]] = []
        self.directories: dict[str, list] = {}
        self.closed = False
        self.command_stdout = command_stdout
        self.command_stderr = command_stderr
        self.command_exit = command_exit
        self.shell: FakeShellChannel | None = None

    def run(
        self,
        command: str,
        timeout: float = 120.0,
        *,
        cwd: str | None = None,
        use_pty: bool = False,
        login_shell: bool = False,
    ):
        from app.services.vps.ssh import CommandResult

        self.commands.append(command)
        self.run_kwargs.append(
            {"cwd": cwd, "use_pty": use_pty, "login_shell": login_shell, "timeout": timeout}
        )
        if command.startswith("sha256sum"):
            return CommandResult(exit_code=1, stdout="", stderr="")
        return CommandResult(
            exit_code=self.command_exit,
            stdout=self.command_stdout,
            stderr=self.command_stderr,
        )

    def upload(self, content: bytes, remote_path: str, mode: int = 0o600) -> None:
        self.uploads.append((content, remote_path, mode))

    def upload_stream(self, source, remote_path: str, **kwargs):
        from app.services.vps.ssh import UploadResult

        content = source.read()
        self.uploads.append((content, remote_path, kwargs.get("mode", 0o644)))
        return UploadResult(
            remote_path=remote_path,
            size=len(content),
            sha256=hashlib.sha256(content).hexdigest(),
            mode=kwargs.get("mode", 0o644),
        )

    def list_directory(self, remote_path: str, *, show_hidden: bool = True, limit: int = 2000):
        from app.services.vps.ssh import DirectoryListing

        # 真实实现会把 "." 解析为登录用户主目录，测试替身同样处理。
        path = "/root" if remote_path in ("", ".") else remote_path
        entries = [
            item
            for item in self.directories.get(path, [])
            if show_hidden or not item.name.startswith(".")
        ]
        entries.sort(key=lambda item: (item.kind != "directory", item.name.lower()))
        return DirectoryListing(
            path=path,
            entries=tuple(entries[:limit]),
            truncated=len(entries) > limit,
            home="/root",
        )

    def open_shell(self, *, term: str = "xterm-256color", width: int = 120, height: int = 32):
        self.shell = FakeShellChannel()
        return self.shell

    def open_tunnel(self, remote_host: str, remote_port: int):
        raise AssertionError("测试不应建立真实隧道")

    def close(self) -> None:
        self.closed = True


class FakePanelClient:
    """3x-ui 客户端替身。"""

    last_instance: "FakePanelClient | None" = None
    inbound: dict | None = None
    calls: list[tuple[str, dict | None]] = []

    def __init__(
        self,
        session,
        *,
        port: int,
        base_path: str,
        scheme: str,
        username: str,
        password: str,
        host_header: str | None = None,
    ):
        self.port = port
        self.base_path = base_path
        self.username = username
        self.password = password
        self.host_header = host_header
        self.closed = False
        FakePanelClient.last_instance = self

    def login(self) -> bool:
        return True

    def list_inbounds(self):
        from app.services.vps.xui import XuiInbound

        return [XuiInbound(FakePanelClient.inbound)] if FakePanelClient.inbound else []

    def get_inbound(self, inbound_id: int):
        from app.services.vps.xui import XuiInbound

        if FakePanelClient.inbound is None or FakePanelClient.inbound["id"] != inbound_id:
            return None
        return XuiInbound(FakePanelClient.inbound)

    def add_inbound(self, payload: dict) -> None:
        FakePanelClient.calls.append(("add", payload))
        FakePanelClient.inbound = {
            "id": 1,
            "remark": payload["remark"],
            "protocol": payload["protocol"],
            "port": payload["port"],
            "listen": payload["listen"],
            "enable": payload["enable"],
            "settings": payload["settings"],
            "streamSettings": payload["streamSettings"],
            "sniffing": payload["sniffing"],
            "total": 0,
            "up": 0,
            "down": 0,
        }

    def update_inbound(self, inbound_id: int, payload: dict) -> None:
        FakePanelClient.calls.append(("update", payload))
        assert FakePanelClient.inbound is not None
        FakePanelClient.inbound.update(payload)

    def delete_inbound(self, inbound_id: int) -> None:
        FakePanelClient.calls.append(("delete", {"id": inbound_id}))
        FakePanelClient.inbound = None

    def set_enable(self, inbound_id: int, enable: bool) -> None:
        FakePanelClient.calls.append(("set_enable", {"id": inbound_id, "enable": enable}))
        assert FakePanelClient.inbound is not None
        FakePanelClient.inbound["enable"] = enable

    def close(self) -> None:
        self.closed = True


class FakeSuiPanelClient:
    """S-UI 客户端替身：返回固定的入站与分享链接。"""

    settings_calls: list[dict[str, str]] = []
    delete_calls: list[str] = []

    def __init__(
        self,
        session,
        *,
        port: int,
        base_path: str,
        scheme: str,
        username: str,
        password: str,
        host_header: str | None = None,
    ):
        self.port = port
        self.base_path = base_path
        self.scheme = scheme
        self.username = username
        self.password = password
        self.host_header = host_header
        self.closed = False

    def login(self) -> bool:
        return True

    def list_inbounds(self):
        from app.services.vps.sui import SuiInbound

        return [
            SuiInbound(
                {
                    "id": 1,
                    "type": "vless",
                    "tag": "edge",
                    "listen_port": 443,
                    "enable": True,
                    "users": [{"name": "alice"}],
                }
            )
        ]

    def get_inbound(self, inbound_id: int):
        from app.services.vps.sui import SuiInbound

        if inbound_id != 1:
            return None
        return SuiInbound(
            {
                "id": 1,
                "type": "vless",
                "tag": "edge",
                "listen_port": 443,
                "enable": True,
                "users": [{"name": "alice"}],
            }
        )

    def list_inbound_links(self, inbound_id: int):
        from app.services.vps.sui import SuiClientLink

        if inbound_id != 1:
            return []
        return [
            SuiClientLink(
                uri="vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls#edge",
                remark="edge",
                client_id=11,
                client_name="alice",
                client_remark="alice-remark",
                enabled=True,
            )
        ]

    def update_settings(self, settings: dict[str, str]):
        FakeSuiPanelClient.settings_calls.append(dict(settings))
        return None

    def delete_inbound(self, tag: str) -> None:
        FakeSuiPanelClient.delete_calls.append(tag)

    def close(self) -> None:
        self.closed = True


class FakeSuiNodeGeneratorClient:
    """S-UI 一键生成替身：模拟 TLS、客户端、入站与分享链接的最小状态机。"""

    last_instance: "FakeSuiNodeGeneratorClient | None" = None

    def __init__(
        self,
        session,
        *,
        port: int,
        base_path: str,
        scheme: str,
        username: str,
        password: str,
        host_header: str | None = None,
    ):
        self.port = port
        self.base_path = base_path
        self.scheme = scheme
        self.username = username
        self.password = password
        self.host_header = host_header
        self.inbounds: list[dict] = []
        self.clients: list[dict] = []
        self.closed = False
        FakeSuiNodeGeneratorClient.last_instance = self

    def login(self) -> bool:
        return True

    def list_inbounds(self):
        from app.services.vps.sui import SuiInbound

        return [SuiInbound(item) for item in self.inbounds]

    def get_inbound(self, inbound_id: int):
        from app.services.vps.sui import SuiInbound

        return next(
            (SuiInbound(item) for item in self.inbounds if item["id"] == inbound_id),
            None,
        )

    def list_tls(self):
        from app.services.vps.sui import SuiTls

        return [
            SuiTls(
                {
                    "id": 4,
                    "name": "existing tls",
                    "server": {
                        "enabled": True,
                        "server_name": "edge.example.com",
                        "certificate_path": "/etc/s-ui/fullchain.pem",
                        "key_path": "/etc/s-ui/privkey.pem",
                    },
                    "client": {"enabled": True, "server_name": "edge.example.com"},
                }
            )
        ]

    def list_clients(self):
        from app.services.vps.sui import SuiClient

        return [SuiClient(item) for item in self.clients]

    def create_client(self, payload: dict) -> None:
        self.clients.append({**payload, "id": len(self.clients) + 1, "links": []})

    def create_inbound(self, payload: dict, *, client_ids: list[int]) -> None:
        self.inbounds.append(
            {
                **payload,
                "id": len(self.inbounds) + 1,
                "type": payload["type"],
                "tag": payload["tag"],
                "listen_port": payload["listen_port"],
                "users": [{"id": item} for item in client_ids],
            }
        )

    def list_inbound_links(self, inbound_id: int):
        from app.services.vps.sui import SuiClientLink

        inbound = next(item for item in self.inbounds if item["id"] == inbound_id)
        client = self.clients[0]
        return [
            SuiClientLink(
                uri=(
                    f"anytls://secret@{inbound['addrs'][0]['server']}:"
                    f"{inbound['listen_port']}?security=tls#demo"
                ),
                remark=inbound["tag"],
                client_id=client["id"],
                client_name=client["name"],
                client_remark="",
                enabled=True,
            )
        ]

    def close(self) -> None:
        self.closed = True


class FakeSuiDiscoveryGeneratorClient(FakeSuiNodeGeneratorClient):
    """初始没有 TLS 记录的生成器替身，用于验证自动发现服务器证书。"""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.tls_records: list[dict] = []

    def list_tls(self):
        from app.services.vps.sui import SuiTls

        return [SuiTls(item) for item in self.tls_records]

    def create_tls(self, payload: dict) -> None:
        self.tls_records.append({"id": len(self.tls_records) + 1, **payload})


class FakeSuiAlpnGeneratorClient(FakeSuiDiscoveryGeneratorClient):
    """预置一条 TCP TLS 记录，用于验证 QUIC 模板会另建 h3 记录。"""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.tls_records = [
            {
                "id": 4,
                "name": "tcp-tls",
                "server": {
                    "enabled": True,
                    "server_name": "edge.example.com",
                    "alpn": ["h2", "http/1.1"],
                    "certificate_path": "/etc/proxyhub/certs/edge.example.com/fullchain.pem",
                    "key_path": "/etc/proxyhub/certs/edge.example.com/privkey.pem",
                },
                "client": {
                    "enabled": True,
                    "server_name": "edge.example.com",
                    "alpn": ["h2", "http/1.1"],
                },
            }
        ]


@pytest.fixture
def ssh_stub(monkeypatch):
    """替换 SSH 连接工厂，并复用与生产一致的指纹校验逻辑。"""

    from app.services.vps import ssh as vps_ssh

    state: dict[str, object] = {
        "fingerprint": "SHA256:test-fingerprint",
        "error": None,
        "sessions": [],
        "command_stdout": "",
        "command_stderr": "",
        "command_exit": 0,
        "directories": {},
    }

    def opener(target, expected):
        error = state["error"]
        if error is not None:
            raise error
        session = FakeSshSession(
            str(state["fingerprint"]),
            command_stdout=str(state["command_stdout"]),
            command_stderr=str(state["command_stderr"]),
            command_exit=int(state["command_exit"]),  # type: ignore[arg-type]
        )
        session.directories = state["directories"]  # type: ignore[assignment]
        state["sessions"].append(session)  # type: ignore[union-attr]
        return vps_ssh._verify_fingerprint(session, expected)

    vps_ssh.set_session_opener(opener)
    try:
        yield state
    finally:
        vps_ssh.set_session_opener(None)


@pytest.fixture
def inline_jobs():
    from app.services.vps import jobs

    jobs.set_inline(True)
    try:
        yield
    finally:
        jobs.set_inline(False)


@pytest.fixture(autouse=True)
def reset_fake_panel_client():
    FakePanelClient.inbound = None
    FakePanelClient.calls = []
    yield


def _create_server(client, name: str = "test-vps", **overrides) -> dict:
    payload = {
        "name": name,
        "host": "203.0.113.10",
        "ssh_port": 22,
        "ssh_user": "root",
        "auth_method": "password",
        "password": SSH_PASSWORD,
    }
    payload.update(overrides)
    response = client.post(
        "/api/vps/servers",
        json=payload,
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_requires_authentication(anonymous_client) -> None:
    response = anonymous_client.get("/api/vps/servers")
    assert response.status_code in (401, 503)


def test_create_server_never_returns_password(client, session) -> None:
    body = _create_server(client)
    assert body["password_configured"] is True
    assert "password" not in body
    assert body["status"] == "unknown"

    raw = session.execute(text("SELECT password FROM vps_servers WHERE id = :id"), {"id": body["id"]})
    ciphertext = raw.scalar_one()
    assert ciphertext.startswith("enc:v1:")
    assert SSH_PASSWORD not in ciphertext


def test_server_ssh_proxy_round_trip_and_encrypts_password(client, session) -> None:
    from app.services.vps import service as vps_service

    body = _create_server(
        client,
        name="proxy-vps",
        proxy_enabled=True,
        proxy_type="socks5",
        proxy_host="host.docker.internal",
        proxy_port=7890,
        proxy_username="proxy-user",
        proxy_password="proxy-password",
    )
    assert body["proxy_enabled"] is True
    assert body["proxy_type"] == "socks5"
    assert body["proxy_host"] == "host.docker.internal"
    assert body["proxy_port"] == 7890
    assert body["proxy_username"] == "proxy-user"
    assert body["proxy_password_configured"] is True
    assert "proxy_password" not in body

    raw = session.execute(
        text("SELECT proxy_password FROM vps_servers WHERE id = :id"), {"id": body["id"]}
    ).scalar_one()
    assert raw.startswith("enc:v1:")
    assert "proxy-password" not in raw

    server = vps_service.get_server(session, body["id"])
    target = vps_service.target_for(server)
    assert target.proxy is not None
    assert target.proxy.kind == "socks5"
    assert target.proxy.host == "host.docker.internal"
    assert target.proxy.port == 7890
    assert target.proxy.username == "proxy-user"
    assert target.proxy.password == "proxy-password"

    updated = client.patch(
        f"/api/vps/servers/{body['id']}",
        json={
            "proxy_enabled": True,
            "proxy_type": "http",
            "proxy_host": "127.0.0.1",
            "proxy_port": 8080,
            "proxy_username": None,
        },
    )
    assert updated.status_code == 200, updated.text
    updated_body = updated.json()
    assert updated_body["proxy_type"] == "http"
    assert updated_body["proxy_host"] == "127.0.0.1"
    assert updated_body["proxy_port"] == 8080
    assert updated_body["proxy_username"] is None
    assert updated_body["proxy_password_configured"] is False


def test_duplicate_name_conflicts(client) -> None:
    _create_server(client)
    response = client.post(
        "/api/vps/servers",
        json={
            "name": "test-vps",
            "host": "203.0.113.11",
            "ssh_user": "root",
            "auth_method": "password",
            "password": SSH_PASSWORD,
        },
    )
    assert response.status_code == 409


def test_check_server_online(client, ssh_stub, monkeypatch) -> None:
    from app.services.vps import service as vps_service
    from app.services.vps.scripts import ScriptResult

    monkeypatch.setattr(
        vps_service,
        "run_script",
        lambda *args, **kwargs: ScriptResult(
            data={
                "hostname": "demo",
                "os": "Ubuntu 24.04",
                "kernel": "6.8.0",
                "arch": "x86_64",
                "cpu_cores": "2",
                "load1": "0.15",
                "mem_total_mb": "2048",
                "mem_used_mb": "512",
                "disk_total_mb": "40000",
                "disk_used_mb": "8000",
                "uptime_seconds": "3600",
            },
            stdout="",
            stderr="",
        ),
    )
    server = _create_server(client)
    response = client.post(f"/api/vps/servers/{server['id']}/check")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["status"] == "online"
    assert payload["latency_ms"] is not None
    assert payload["metrics"]["cpu_cores"] == 2
    assert payload["host_key_fingerprint"] == "SHA256:test-fingerprint"

    detail = client.get(f"/api/vps/servers/{server['id']}").json()
    assert detail["status"] == "online"
    assert detail["host_key_fingerprint"] == "SHA256:test-fingerprint"


def test_check_server_offline_returns_reason(client, ssh_stub) -> None:
    server = _create_server(client)
    ssh_stub["error"] = SshConnectionError("连接超时")
    response = client.post(f"/api/vps/servers/{server['id']}/check")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "offline"
    assert "连接超时" in payload["error"]


def test_check_server_pins_host_key_when_sysinfo_fails(
    client, ssh_stub, monkeypatch
) -> None:
    from app.services.vps import service as vps_service
    from app.services.vps.errors import RemoteCommandError

    monkeypatch.setattr(
        vps_service,
        "run_script",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            RemoteCommandError("采集脚本失败")
        ),
    )
    server = _create_server(client)
    response = client.post(f"/api/vps/servers/{server['id']}/check")
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "offline"

    detail = client.get(f"/api/vps/servers/{server['id']}").json()
    assert detail["host_key_fingerprint"] == "SHA256:test-fingerprint"
    assert detail["host_key_algorithm"] == "ssh-ed25519"


def test_exec_command_returns_output_and_writes_operation(client, ssh_stub) -> None:
    server = _create_server(client)
    ssh_stub["command_stdout"] = "hello from vps\n"

    response = client.post(
        f"/api/vps/servers/{server['id']}/exec",
        json={
            "command": "echo hello",
            "cwd": "/tmp",
            "login_shell": False,
            "use_pty": False,
            "timeout_seconds": 30,
        },
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["stdout"] == "hello from vps\n"
    assert payload["exit_code"] == 0
    assert payload["truncated"] is False

    session = ssh_stub["sessions"][-1]
    assert session.commands[-1] == "echo hello"
    assert session.run_kwargs[-1]["cwd"] == "/tmp"
    assert session.run_kwargs[-1]["timeout"] == 30.0

    operations = client.get(f"/api/vps/servers/{server['id']}/operations").json()
    exec_op = next(item for item in operations if item["action"] == "ssh_exec")
    assert exec_op["status"] == "succeeded"
    assert exec_op["params"]["command"] == "echo hello"
    assert exec_op["result"]["exit_code"] == 0


def test_exec_command_nonzero_exit_still_returns_output(client, ssh_stub) -> None:
    server = _create_server(client)
    ssh_stub["command_exit"] = 2
    ssh_stub["command_stderr"] = "permission denied\n"

    response = client.post(
        f"/api/vps/servers/{server['id']}/exec",
        json={"command": "cat /root/secret", "login_shell": False},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["exit_code"] == 2
    assert payload["stderr"] == "permission denied\n"

    operations = client.get(f"/api/vps/servers/{server['id']}/operations").json()
    exec_op = next(item for item in operations if item["action"] == "ssh_exec")
    assert exec_op["status"] == "failed"
    assert "退出码 2" in (exec_op["error"] or "")


def test_upload_streams_file_and_writes_operation(client, ssh_stub) -> None:
    server = _create_server(client)
    content = b"hello upload"
    response = client.put(
        f"/api/vps/servers/{server['id']}/upload",
        params={
            "remote_path": "/tmp/app.conf",
            "mode": "0600",
            "overwrite": True,
            "create_parents": True,
            "verify": False,
        },
        content=content,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["remote_path"] == "/tmp/app.conf"
    assert payload["size"] == len(content)
    assert payload["sha256"] == hashlib.sha256(content).hexdigest()
    assert payload["mode"] == "0600"

    session = ssh_stub["sessions"][-1]
    assert session.uploads[-1][0] == content
    assert session.uploads[-1][1] == "/tmp/app.conf"
    assert session.uploads[-1][2] == 0o600

    operations = client.get(f"/api/vps/servers/{server['id']}/operations").json()
    upload_op = next(item for item in operations if item["action"] == "ssh_upload")
    assert upload_op["status"] == "succeeded"
    assert upload_op["params"]["remote_path"] == "/tmp/app.conf"
    assert upload_op["result"]["size"] == len(content)


def test_upload_appends_filename_and_rejects_relative_path(client, ssh_stub) -> None:
    server = _create_server(client)
    response = client.put(
        f"/api/vps/servers/{server['id']}/upload",
        params={"remote_path": "/tmp/", "filename": "a b.txt", "verify": False},
        content=b"x",
        headers={"Content-Type": "application/octet-stream"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["remote_path"] == "/tmp/a b.txt"

    response = client.put(
        f"/api/vps/servers/{server['id']}/upload",
        params={"remote_path": "relative/file.txt"},
        content=b"x",
        headers={"Content-Type": "application/octet-stream"},
    )
    assert response.status_code == 422


def test_upload_rejects_invalid_mode(client, ssh_stub) -> None:
    server = _create_server(client)
    response = client.put(
        f"/api/vps/servers/{server['id']}/upload",
        params={"remote_path": "/tmp/a.txt", "mode": "0999"},
        content=b"x",
        headers={"Content-Type": "application/octet-stream"},
    )
    assert response.status_code == 422


def test_list_remote_files_returns_directory_entries(client, ssh_stub) -> None:
    from app.services.vps.ssh import RemoteFileEntry

    server = _create_server(client)
    ssh_stub["directories"] = {  # type: ignore[index]
        "/root": [
            RemoteFileEntry(
                name="app.conf",
                path="/root/app.conf",
                kind="file",
                size=42,
                mode=0o644,
                modified_ts=1700000000,
            ),
            RemoteFileEntry(
                name="logs",
                path="/root/logs",
                kind="directory",
                mode=0o755,
                modified_ts=1700000100,
            ),
            RemoteFileEntry(name=".env", path="/root/.env", kind="file", mode=0o600),
        ]
    }

    response = client.get(
        f"/api/vps/servers/{server['id']}/files",
        params={"path": "/root/"},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["path"] == "/root"
    assert payload["parent"] == "/"
    assert [item["name"] for item in payload["entries"]] == ["logs", ".env", "app.conf"]
    file_entry = next(item for item in payload["entries"] if item["name"] == "app.conf")
    assert file_entry["kind"] == "file"
    assert file_entry["size"] == 42
    assert file_entry["mode"] == "0644"
    assert file_entry["modified_at"] is not None

    filtered = client.get(
        f"/api/vps/servers/{server['id']}/files",
        params={"path": "/root", "show_hidden": False},
    )
    assert filtered.status_code == 200
    assert ".env" not in {item["name"] for item in filtered.json()["entries"]}


def test_list_remote_files_rejects_relative_path(client, ssh_stub) -> None:
    server = _create_server(client)
    response = client.get(
        f"/api/vps/servers/{server['id']}/files",
        params={"path": "relative/path"},
    )
    assert response.status_code == 422


def test_list_remote_files_defaults_to_home_directory(client, ssh_stub) -> None:
    from app.services.vps.ssh import RemoteFileEntry

    server = _create_server(client)
    ssh_stub["directories"] = {  # type: ignore[index]
        "/root": [RemoteFileEntry(name="note.txt", path="/root/note.txt", kind="file")]
    }

    server_id = server["id"]
    response = client.get(f"/api/vps/servers/{server_id}/files")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["path"] == "/root"
    assert payload["home"] == "/root"
    assert [item["name"] for item in payload["entries"]] == ["note.txt"]


def test_preflight_pins_host_key(client, ssh_stub, monkeypatch) -> None:
    from app.services.vps import service as vps_service
    from app.services.vps.scripts import ScriptResult

    monkeypatch.setattr(
        vps_service,
        "run_script",
        lambda *args, **kwargs: ScriptResult(
            data={
                "platform": "Ubuntu 24.04",
                "arch": "amd64",
                "systemd": "1",
                "mem_total_mb": "2048",
                "disk_free_mb": "20000",
                "port_free": "1",
                "panel_port": "2053",
                "existing_xui": "0",
            },
            stdout="",
            stderr="",
        ),
    )
    server = _create_server(client)
    response = client.post(
        f"/api/vps/servers/{server['id']}/preflight",
        params={"panel_port": 2053},
    )
    assert response.status_code == 200, response.text
    detail = client.get(f"/api/vps/servers/{server['id']}").json()
    assert detail["host_key_fingerprint"] == "SHA256:test-fingerprint"


def test_ssh_password_preserves_leading_and_trailing_spaces(client, session) -> None:
    from app.models.vps import VpsServer

    password = "  ssh password with spaces  "
    response = client.post(
        "/api/vps/servers",
        json={
            "name": "space-password-vps",
            "host": "203.0.113.30",
            "ssh_user": "root",
            "auth_method": "password",
            "password": password,
        },
    )
    assert response.status_code == 201, response.text
    entity = session.get(VpsServer, response.json()["id"])
    assert entity is not None
    assert entity.password == password


def test_host_key_change_is_blocked(client, ssh_stub, monkeypatch) -> None:
    from app.services.vps import service as vps_service
    from app.services.vps.scripts import ScriptResult

    monkeypatch.setattr(
        vps_service, "run_script", lambda *a, **k: ScriptResult(data={}, stdout="", stderr="")
    )
    server = _create_server(client)
    client.post(f"/api/vps/servers/{server['id']}/check")

    ssh_stub["fingerprint"] = "SHA256:another-fingerprint"
    response = client.post(f"/api/vps/servers/{server['id']}/check")
    assert response.status_code == 409
    assert "指纹" in response.text


def test_confirm_host_key_updates_fingerprint(client, ssh_stub, monkeypatch) -> None:
    from app.services.vps import service as vps_service
    from app.services.vps.scripts import ScriptResult

    monkeypatch.setattr(
        vps_service, "run_script", lambda *a, **k: ScriptResult(data={}, stdout="", stderr="")
    )
    server = _create_server(client)
    client.post(f"/api/vps/servers/{server['id']}/check")

    ssh_stub["fingerprint"] = "SHA256:new-fingerprint"
    response = client.patch(
        f"/api/vps/servers/{server['id']}", json={"confirm_host_key": True}
    )
    assert response.status_code == 200, response.text
    assert response.json()["host_key_fingerprint"] == "SHA256:new-fingerprint"


def test_change_host_resets_trusted_fingerprint(client, ssh_stub, monkeypatch) -> None:
    from app.services.vps import service as vps_service
    from app.services.vps.scripts import ScriptResult

    monkeypatch.setattr(
        vps_service, "run_script", lambda *a, **k: ScriptResult(data={}, stdout="", stderr="")
    )
    server = _create_server(client)
    client.post(f"/api/vps/servers/{server['id']}/check")

    response = client.patch(
        f"/api/vps/servers/{server['id']}", json={"host": "198.51.100.20"}
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["host"] == "198.51.100.20"
    assert payload["host_key_fingerprint"] is None
    assert payload["status"] == "unknown"


def test_preflight_returns_checks(client, ssh_stub, monkeypatch) -> None:
    from app.services.vps import service as vps_service
    from app.services.vps.scripts import ScriptResult

    monkeypatch.setattr(
        vps_service,
        "run_script",
        lambda *args, **kwargs: ScriptResult(
            data={
                "platform": "Ubuntu 24.04",
                "arch": "amd64",
                "systemd": "1",
                "mem_total_mb": "2048",
                "disk_free_mb": "20000",
                "port_free": "1",
                "panel_port": "2053",
                "existing_xui": "0",
                "domain": "panel.example.com",
                "resolved_ip": "203.0.113.10",
                "public_ip": "203.0.113.10",
                "ntp_synced": "yes",
            },
            stdout="",
            stderr="",
        ),
    )
    server = _create_server(client)
    response = client.post(
        f"/api/vps/servers/{server['id']}/preflight",
        params={"domain": "panel.example.com", "panel_port": 2053},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["ready"] is True
    assert {item["key"] for item in payload["checks"]} >= {"platform", "systemd", "port", "dns"}


def test_preflight_sui_reports_existing_installation(
    client, ssh_stub, monkeypatch
) -> None:
    from app.services.vps import service as vps_service
    from app.services.vps.scripts import ScriptResult

    monkeypatch.setattr(
        vps_service,
        "run_script",
        lambda *args, **kwargs: ScriptResult(
            data={
                "platform": "Ubuntu 24.04",
                "arch": "amd64",
                "systemd": "1",
                "mem_total_mb": "2048",
                "disk_free_mb": "20000",
                "port_free": "0",
                "panel_port": "2095",
                "existing_xui": "0",
                "existing_sui": "1",
                "existing_sui_version": "s-ui v1.6.7",
            },
            stdout="",
            stderr="",
        ),
    )
    server = _create_server(client, name="sui-preflight")
    response = client.post(
        f"/api/vps/servers/{server['id']}/preflight",
        params={"panel_port": 2095, "panel_kind": "s-ui"},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    checks = {item["key"]: item for item in payload["checks"]}
    assert checks["existing"]["label"] == "已有 S-UI 安装"
    assert checks["existing"]["ok"] is False
    assert "接管已有面板" in checks["existing"]["detail"]
    assert payload["ready"] is True


def test_adopt_existing_panel(client, ssh_stub, monkeypatch) -> None:
    from app.services.vps import service as vps_service

    monkeypatch.setattr(vps_service, "XuiPanelClient", FakePanelClient)
    server = _create_server(client)
    response = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "port": 2053,
            "web_base_path": "/abcd1234",
            "domain": "panel.example.com",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
            "access_mode": "tunnel",
        },
    )
    assert response.status_code == 201, response.text
    payload = response.json()
    assert payload["status"] == "installed"
    assert payload["scheme"] == "http"
    assert payload["password_configured"] is True
    assert "password" not in payload


def test_adopt_rejects_unsafe_web_base_path(client, ssh_stub) -> None:
    server = _create_server(client)
    response = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "port": 2053,
            "web_base_path": "/panel\r\nX-Test: injected",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
            "access_mode": "tunnel",
        },
    )
    assert response.status_code == 422


def test_scan_existing_panel_certificate_registers_external_record(
    client, ssh_stub, monkeypatch
) -> None:
    from app.services.vps import service as vps_service
    from app.services.vps.ssh import CommandResult

    class CertificateSession(FakeSshSession):
        def run(
            self,
            command: str,
            timeout: float = 120.0,
            *,
            cwd: str | None = None,
            use_pty: bool = False,
            login_shell: bool = False,
        ):
            if "setting -getCert" in command:
                return CommandResult(
                    exit_code=0,
                    stdout="cert: /etc/fullchain.pem\nkey: /etc/privkey.pem\n",
                    stderr="",
                )
            if command.startswith("test -r "):
                return CommandResult(exit_code=0, stdout="", stderr="")
            if "-ext subjectAltName" in command:
                return CommandResult(
                    exit_code=0,
                    stdout=(
                        "X509v3 Subject Alternative Name:\n"
                        "    DNS:panel.example.com, DNS:www.panel.example.com\n"
                    ),
                    stderr="",
                )
            if command.startswith("openssl x509 "):
                return CommandResult(
                    exit_code=0,
                    stdout=(
                        "subject=CN = panel.example.com\n"
                        "issuer=C = US, O = Let's Encrypt, CN = R3\n"
                        "notBefore=Sep 20 23:01:31 2029 GMT\n"
                        "notAfter=Dec 19 23:01:30 2030 GMT\n"
                        "SHA256 Fingerprint=AA:BB:CC:DD\n"
                    ),
                    stderr="",
                )
            return super().run(command, timeout)

    monkeypatch.setattr(vps_service, "XuiPanelClient", FakePanelClient)
    server = _create_server(client)
    adopted = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "port": 2053,
            "web_base_path": "/abcd1234",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
            "access_mode": "tunnel",
        },
    )
    assert adopted.status_code == 201, adopted.text
    panel_id = adopted.json()["id"]

    scan_session = CertificateSession()
    monkeypatch.setattr(vps_service, "open_server_session", lambda _server: scan_session)
    scanned = client.post(f"/api/vps/panels/{panel_id}/certificates/scan")
    assert scanned.status_code == 200, scanned.text
    payload = scanned.json()
    assert payload["domain"] == "panel.example.com"
    assert payload["provider"] == "external"
    assert payload["auto_renew"] is False
    assert payload["cert_path"] == "/etc/fullchain.pem"
    assert payload["fingerprint"] == "AA:BB:CC:DD"
    assert payload["status"] == "active"

    repeated = client.post(f"/api/vps/panels/{panel_id}/certificates/scan")
    assert repeated.status_code == 200, repeated.text
    assert repeated.json()["id"] == payload["id"]
    assert len(
        client.get("/api/vps/certificates", params={"server_id": server["id"]}).json()
    ) == 1
    assert client.get("/api/vps/summary").json()["certificates_total"] == 1

    renew = client.post(f"/api/vps/certificates/{payload['id']}/renew")
    assert renew.status_code == 409
    assert "外部工具" in renew.text


def test_install_runs_end_to_end_with_inline_jobs(
    client, ssh_stub, monkeypatch, inline_jobs, session
) -> None:
    from app.services.vps import installer
    from app.services.vps.scripts import ScriptResult

    captured: list[tuple[str, dict]] = []

    def fake_run(session_, name, params=None, *, timeout=180.0):
        captured.append((name, dict(params or {})))
        data = {
            "preflight": {
                "platform": "Ubuntu 24.04",
                "arch": "amd64",
                "systemd": "1",
                "mem_total_mb": "2048",
                "disk_free_mb": "20000",
                "port_free": "1",
                "panel_port": "2053",
                "existing_xui": "0",
            },
            "install_xui": {
                "version": "3.11.0",
                "listen_addr": "127.0.0.1:2053",
                "web_base_path": "/deadbeef",
            },
        }[name]
        return ScriptResult(data=data, stdout="", stderr="")

    monkeypatch.setattr(installer, "run_script", fake_run)
    monkeypatch.setattr(installer, "XuiPanelClient", FakePanelClient)

    server = _create_server(client)
    response = client.post(
        f"/api/vps/servers/{server['id']}/install",
        json={
            "panel_port": 2053,
            "panel_username": PANEL_USER,
            "panel_password": PANEL_PASSWORD,
            "issue_certificate": False,
            "access_mode": "tunnel",
        },
    )
    assert response.status_code == 202, response.text
    operation_id = response.json()["operation_id"]

    operation = client.get(f"/api/vps/operations/{operation_id}").json()
    assert operation["status"] == "succeeded", operation
    assert [step["status"] for step in operation["steps"]] == ["succeeded"] * len(
        operation["steps"]
    )
    assert PANEL_PASSWORD not in str(operation["params"])
    assert PANEL_PASSWORD not in str(operation["result"])

    names = [name for name, _params in captured]
    assert names == ["preflight", "install_xui"]

    panels = client.get(f"/api/vps/servers/{server['id']}/panels").json()
    assert len(panels) == 1
    assert panels[0]["status"] == "installed"
    assert panels[0]["scheme"] == "http"

    raw = session.execute(text("SELECT password FROM vps_panels")).scalar_one()
    assert raw.startswith("enc:v1:")
    assert PANEL_PASSWORD not in raw


def test_adopt_sui_panel_uses_sui_defaults(client, ssh_stub, monkeypatch) -> None:
    from app.services.vps import service as vps_service

    monkeypatch.setattr(vps_service, "SuiPanelClient", FakeSuiPanelClient)
    server = _create_server(client, name="sui-adopt")
    response = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "kind": "s-ui",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
        },
    )
    assert response.status_code == 201, response.text
    payload = response.json()
    assert payload["kind"] == "s-ui"
    assert payload["port"] == 2095
    assert payload["web_base_path"] == "/app"
    assert payload["scheme"] == "http"
    assert payload["access_mode"] == "tunnel"
    assert payload["status"] == "installed"
    assert "password" not in payload


def test_delete_sui_inbound_uses_tag_and_requires_remark(
    client, ssh_stub, monkeypatch
) -> None:
    from app.services.vps import service as vps_service

    FakeSuiPanelClient.delete_calls = []
    monkeypatch.setattr(vps_service, "SuiPanelClient", FakeSuiPanelClient)
    server = _create_server(client, name="sui-delete-inbound")
    adopted = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "kind": "s-ui",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
        },
    )
    assert adopted.status_code == 201, adopted.text
    panel_id = adopted.json()["id"]

    mismatch = client.post(
        f"/api/vps/panels/{panel_id}/inbounds/1/delete",
        json={"confirm_remark": "wrong-name"},
    )
    assert mismatch.status_code == 422, mismatch.text
    assert FakeSuiPanelClient.delete_calls == []

    deleted = client.post(
        f"/api/vps/panels/{panel_id}/inbounds/1/delete",
        json={"confirm_remark": "edge"},
    )
    assert deleted.status_code == 200, deleted.text
    assert deleted.json()["remark"] == "edge"
    assert FakeSuiPanelClient.delete_calls == ["edge"]

    operations = client.get(f"/api/vps/servers/{server['id']}/operations").json()
    delete_ops = [item for item in operations if item["action"] == "inbound_delete"]
    assert delete_ops and delete_ops[0]["status"] == "succeeded"
    assert delete_ops[0]["result"]["remark"] == "edge"


def test_generate_anytls_node_on_sui_creates_inbound(
    client, ssh_stub, monkeypatch
) -> None:
    from app.services.vps import service as vps_service

    monkeypatch.setattr(vps_service, "SuiPanelClient", FakeSuiNodeGeneratorClient)
    server = _create_server(client, name="sui-generator")
    adopted = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "kind": "s-ui",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
        },
    )
    assert adopted.status_code == 201, adopted.text
    panel_id = adopted.json()["id"]

    options = client.get(f"/api/vps/panels/{panel_id}/node-generator")
    assert options.status_code == 200, options.text
    presets = {item["id"]: item for item in options.json()["presets"]}
    assert {"anytls", "hysteria2", "tuic", "vless-reality"} <= set(presets)
    assert presets["anytls"]["available"] is True

    response = client.post(
        f"/api/vps/panels/{panel_id}/node-generator",
        json={"preset": "anytls", "port": 23456, "remark": "anytls-edge"},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["preset"] == "anytls"
    assert body["protocol"] == "anytls"
    assert body["port"] == 23456
    assert body["remark"] == "anytls-edge"
    assert body["share_links"][0].startswith("anytls://")

    fake = FakeSuiNodeGeneratorClient.last_instance
    assert fake is not None
    assert fake.inbounds[0]["type"] == "anytls"
    assert fake.inbounds[0]["tls_id"] == 4
    assert fake.clients[0]["config"]["anytls"]["password"]


def test_generate_anytls_on_sui_discovers_server_certificate(
    client, ssh_stub, monkeypatch, session
) -> None:
    from datetime import datetime, timezone

    from sqlalchemy import select

    from app.models.vps import VpsCertificate
    from app.services.vps import service as vps_service
    from app.services.vps.certificates import ScannedCertificate

    scanned = ScannedCertificate(
        cert_path="/opt/proxyhub/acme/home/edge.example.com_ecc/fullchain.cer",
        key_path="/opt/proxyhub/acme/home/edge.example.com_ecc/edge.example.com.key",
        domain="edge.example.com",
        issuer="C = US, O = Let's Encrypt, CN = R12",
        not_before=datetime(2026, 11, 12, tzinfo=timezone.utc),
        not_after=datetime(2027, 2, 10, tzinfo=timezone.utc),
        fingerprint="AA:BB:CC",
    )
    monkeypatch.setattr(vps_service, "SuiPanelClient", FakeSuiDiscoveryGeneratorClient)
    monkeypatch.setattr(vps_service, "discover_certificates", lambda _session: [scanned])

    server = _create_server(client, name="sui-discovered-cert")
    adopted = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "kind": "s-ui",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
        },
    )
    assert adopted.status_code == 201, adopted.text
    panel_id = adopted.json()["id"]

    response = client.post(
        f"/api/vps/panels/{panel_id}/node-generator",
        json={"preset": "anytls", "port": 23456, "remark": "anytls-discovered"},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["preset"] == "anytls"
    assert body["share_links"][0].startswith("anytls://")

    fake = FakeSuiDiscoveryGeneratorClient.last_instance
    assert fake is not None
    assert fake.tls_records[0]["server"]["certificate_path"] == scanned.cert_path
    assert fake.tls_records[0]["server"]["key_path"] == scanned.key_path
    assert fake.tls_records[0]["server"]["server_name"] == "edge.example.com"
    assert fake.inbounds[0]["tls_id"] == 1

    cert = session.scalar(select(VpsCertificate))
    assert cert is not None
    assert cert.domain == "edge.example.com"
    assert cert.provider == "external"
    assert cert.purpose == "shared"
    assert cert.auto_renew is False


def test_generate_hysteria2_on_sui_creates_separate_h3_tls(
    client, ssh_stub, monkeypatch
) -> None:
    from datetime import datetime, timezone

    from app.services.vps import service as vps_service
    from app.services.vps.certificates import ScannedCertificate

    scanned = ScannedCertificate(
        cert_path="/etc/proxyhub/certs/edge.example.com/fullchain.pem",
        key_path="/etc/proxyhub/certs/edge.example.com/privkey.pem",
        domain="edge.example.com",
        issuer="C = US, O = Let's Encrypt, CN = R12",
        not_before=datetime(2026, 11, 12, tzinfo=timezone.utc),
        not_after=datetime(2027, 2, 10, tzinfo=timezone.utc),
        fingerprint="AA:BB:CC",
    )
    monkeypatch.setattr(vps_service, "SuiPanelClient", FakeSuiAlpnGeneratorClient)
    monkeypatch.setattr(vps_service, "discover_certificates", lambda _session: [scanned])
    server = _create_server(client, name="sui-h3-tls")
    adopted = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "kind": "s-ui",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
        },
    )
    assert adopted.status_code == 201, adopted.text
    panel_id = adopted.json()["id"]

    response = client.post(
        f"/api/vps/panels/{panel_id}/node-generator",
        json={"preset": "hysteria2", "port": 23457, "remark": "hy2-h3"},
    )

    assert response.status_code == 201, response.text
    fake = FakeSuiAlpnGeneratorClient.last_instance
    assert fake is not None
    assert len(fake.tls_records) == 2
    assert fake.tls_records[1]["server"]["alpn"] == ["h3"]
    assert fake.tls_records[1]["server"]["server_name"] == "edge.example.com"
    assert fake.inbounds[0]["tls_id"] == fake.tls_records[1]["id"]


def test_scan_sui_panel_imports_discovered_certificate(
    client, ssh_stub, monkeypatch
) -> None:
    from datetime import datetime, timezone

    from app.services.vps import service as vps_service
    from app.services.vps.certificates import ScannedCertificate

    scanned = ScannedCertificate(
        cert_path="/opt/proxyhub/acme/home/edge.example.com_ecc/fullchain.cer",
        key_path="/opt/proxyhub/acme/home/edge.example.com_ecc/edge.example.com.key",
        domain="edge.example.com",
        issuer="C = US, O = Let's Encrypt, CN = R12",
        not_before=datetime(2026, 11, 12, tzinfo=timezone.utc),
        not_after=datetime(2027, 2, 10, tzinfo=timezone.utc),
        fingerprint="AA:BB:CC",
    )
    monkeypatch.setattr(vps_service, "discover_certificates", lambda _session: [scanned])
    monkeypatch.setattr(vps_service, "SuiPanelClient", FakeSuiPanelClient)
    server = _create_server(client, name="sui-scan-cert")
    adopted = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "kind": "s-ui",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
        },
    )
    assert adopted.status_code == 201, adopted.text
    panel_id = adopted.json()["id"]

    response = client.post(f"/api/vps/panels/{panel_id}/certificates/scan")

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["domain"] == "edge.example.com"
    assert body["provider"] == "external"
    assert body["cert_path"] == scanned.cert_path
    assert body["auto_renew"] is False


def test_import_sui_inbound_reuses_panel_generated_links(
    client, ssh_stub, monkeypatch, session
) -> None:
    from app.models.node import Node
    from app.services.vps import service as vps_service
    from sqlalchemy import select

    monkeypatch.setattr(vps_service, "SuiPanelClient", FakeSuiPanelClient)
    server = _create_server(client, name="sui-import")
    adopted = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "kind": "s-ui",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
        },
    )
    assert adopted.status_code == 201, adopted.text
    panel_id = adopted.json()["id"]

    response = client.post(f"/api/vps/panels/{panel_id}/inbounds/1/import-nodes")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["total"] == 1
    assert body["added"] == 1

    node = session.scalar(select(Node))
    assert node is not None
    assert node.protocol == "vless"
    assert node.port == 443


def test_sync_sui_panel_imports_all_generated_links(
    client, ssh_stub, monkeypatch, session
) -> None:
    from app.models.node import Node
    from app.services.vps import service as vps_service
    from sqlalchemy import select

    monkeypatch.setattr(vps_service, "SuiPanelClient", FakeSuiPanelClient)
    server = _create_server(client, name="sui-sync")
    adopted = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "kind": "s-ui",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
        },
    )
    assert adopted.status_code == 201, adopted.text
    panel_id = adopted.json()["id"]

    response = client.post(f"/api/vps/panels/{panel_id}/nodes/sync")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["inbounds"] == 1
    assert body["total"] == 1
    assert body["added"] == 1
    assert body["missing"] == 0

    assert session.scalar(select(Node)) is not None


def test_install_sui_runs_end_to_end_with_inline_jobs(
    client, ssh_stub, monkeypatch, inline_jobs, session
) -> None:
    from app.services.vps import installer
    from app.services.vps.scripts import ScriptResult

    captured: list[tuple[str, dict]] = []

    def fake_run(session_, name, params=None, *, timeout=180.0):
        captured.append((name, dict(params or {})))
        data = {
            "preflight": {
                "platform": "Ubuntu 24.04",
                "arch": "amd64",
                "systemd": "1",
                "mem_total_mb": "2048",
                "disk_free_mb": "20000",
                "port_free": "1",
                "panel_port": "2095",
                "existing_xui": "0",
                "existing_sui": "0",
            },
            "install_sui": {
                "version": "1.6.7",
                "listen_addr": "0.0.0.0:2095",
                "web_base_path": "/app/",
            },
        }[name]
        return ScriptResult(data=data, stdout="", stderr="")

    FakeSuiPanelClient.settings_calls = []
    monkeypatch.setattr(installer, "run_script", fake_run)
    monkeypatch.setattr(installer, "SuiPanelClient", FakeSuiPanelClient)

    server = _create_server(client, name="sui-install")
    response = client.post(
        f"/api/vps/servers/{server['id']}/install",
        json={
            "panel_kind": "s-ui",
            "panel_username": PANEL_USER,
            "panel_password": PANEL_PASSWORD,
        },
    )
    assert response.status_code == 202, response.text
    operation_id = response.json()["operation_id"]

    operation = client.get(f"/api/vps/operations/{operation_id}").json()
    assert operation["status"] == "succeeded", operation
    assert PANEL_PASSWORD not in str(operation["params"])
    assert PANEL_PASSWORD not in str(operation["result"])
    assert [name for name, _params in captured] == ["preflight", "install_sui"]
    assert captured[1][1]["SUI_VERSION"] == "1.6.7"
    assert captured[1][1]["WEB_BASE_PATH"] == "/app/"

    panels = client.get(f"/api/vps/servers/{server['id']}/panels").json()
    assert len(panels) == 1
    assert panels[0]["kind"] == "s-ui"
    assert panels[0]["port"] == 2095
    assert panels[0]["web_base_path"] == "/app"
    assert panels[0]["scheme"] == "http"
    assert panels[0]["access_mode"] == "tunnel"
    assert FakeSuiPanelClient.settings_calls == [{"webListen": "127.0.0.1"}]

    certificates = client.get(
        "/api/vps/certificates", params={"server_id": server["id"]}
    ).json()
    assert certificates == []

    raw = session.execute(text("SELECT password FROM vps_panels")).scalar_one()
    assert raw.startswith("enc:v1:")
    assert PANEL_PASSWORD not in raw


def test_install_requires_cloudflare_token_for_certificate(
    client, ssh_stub, inline_jobs
) -> None:
    server = _create_server(client)
    response = client.post(
        f"/api/vps/servers/{server['id']}/install",
        json={
            "domain": "panel.example.com",
            "panel_port": 2053,
            "panel_username": PANEL_USER,
            "panel_password": PANEL_PASSWORD,
            "issue_certificate": True,
            "access_mode": "public",
        },
    )
    assert response.status_code == 422
    assert "Cloudflare" in response.text


def test_public_install_requires_certificate(client, ssh_stub) -> None:
    server = _create_server(client)
    response = client.post(
        f"/api/vps/servers/{server['id']}/install",
        json={
            "domain": "panel.example.com",
            "panel_port": 2053,
            "panel_username": PANEL_USER,
            "panel_password": PANEL_PASSWORD,
            "issue_certificate": False,
            "access_mode": "public",
        },
    )
    assert response.status_code == 422
    assert "必须申请证书" in response.text
def test_inbound_actions_are_audited_without_settings(
    client, ssh_stub, monkeypatch
) -> None:
    from app.services.vps import service as vps_service

    monkeypatch.setattr(vps_service, "XuiPanelClient", FakePanelClient)
    server = _create_server(client)
    adopt = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "port": 2053,
            "web_base_path": "/abcd1234",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
            "access_mode": "tunnel",
        },
    )
    assert adopt.status_code == 201, adopt.text
    panel_id = adopt.json()["id"]
    secret_uuid = "11111111-2222-4333-8444-555555555555"

    created = client.post(
        f"/api/vps/panels/{panel_id}/inbounds",
        json={
            "protocol": "vless",
            "port": 443,
            "remark": "edge",
            "listen": "",
            "settings": {"clients": [{"id": secret_uuid}], "decryption": "none"},
            "stream_settings": {"network": "tcp", "security": "none"},
            "sniffing": {"enabled": True},
            "enable": True,
        },
    )
    assert created.status_code == 201, created.text

    updated = client.patch(
        f"/api/vps/panels/{panel_id}/inbounds/1",
        json={"remark": "edge-updated", "port": 8443},
    )
    assert updated.status_code == 200, updated.text

    toggled = client.post(
        f"/api/vps/panels/{panel_id}/inbounds/1/toggle", params={"enable": False}
    )
    assert toggled.status_code == 200, toggled.text

    deleted = client.post(
        f"/api/vps/panels/{panel_id}/inbounds/1/delete",
        json={"confirm_remark": "edge-updated"},
    )
    assert deleted.status_code == 200, deleted.text

    operations = client.get(f"/api/vps/servers/{server['id']}/operations").json()
    actions = [item["action"] for item in operations]
    assert actions[:4] == [
        "inbound_delete",
        "inbound_disable",
        "inbound_update",
        "inbound_create",
    ]
    serialized = str(operations)
    assert secret_uuid not in serialized
    assert "stream_settings" not in serialized
    assert "settings" not in serialized


def test_import_inbound_nodes_adds_then_deduplicates(
    client, ssh_stub, monkeypatch, session
) -> None:
    from sqlalchemy import select

    from app.models.node import Node
    from app.services.vps import service as vps_service

    monkeypatch.setattr(vps_service, "XuiPanelClient", FakePanelClient)
    server = _create_server(client)
    secret_uuid = "11111111-2222-4333-8444-555555555555"
    FakePanelClient.inbound = {
        "id": 1,
        "remark": "reality-edge",
        "protocol": "vless",
        "port": 443,
        "listen": "",
        "enable": True,
        "settings": {
            "clients": [
                {"id": secret_uuid, "email": "alice", "flow": "xtls-rprx-vision", "enable": True}
            ],
            "decryption": "none",
        },
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "serverNames": ["www.apple.com"],
                "shortIds": ["abcd1234"],
                "settings": {"publicKey": "public-key", "fingerprint": "chrome"},
            },
        },
        "sniffing": {},
    }
    adopt = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "port": 2053,
            "web_base_path": "/abcd1234",
            "domain": "panel.example.com",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
            "access_mode": "tunnel",
        },
    )
    assert adopt.status_code == 201, adopt.text
    panel_id = adopt.json()["id"]

    first = client.post(
        f"/api/vps/panels/{panel_id}/inbounds/1/import-nodes"
    )
    assert first.status_code == 200, first.text
    assert first.json() == {
        "inbound_id": 1,
        "total": 1,
        "added": 1,
        "updated": 0,
        "duplicate": 0,
        "missing": 0,
        "failed": 0,
        "errors": [],
    }

    node = session.scalar(select(Node))
    assert node is not None
    node_id = node.id
    assert node.protocol == "vless"
    assert node.server == "panel.example.com"
    assert node.port == 443
    assert node.enabled is True
    assert node.enabled_override is False
    assert node.origin == "panel"
    assert node.panel_id == panel_id
    assert node.inbound_id == 1
    assert node.client_email == "alice"
    assert node.sync_state == "linked"
    assert node.params["reality_public_key"] == "public-key"

    second = client.post(
        f"/api/vps/panels/{panel_id}/inbounds/1/import-nodes"
    )
    assert second.status_code == 200, second.text
    assert second.json()["added"] == 0
    assert second.json()["updated"] == 1
    assert second.json()["duplicate"] == 0
    assert session.scalar(select(Node.id).where(Node.id == node.id)) == node.id
    assert len(session.scalars(select(Node)).all()) == 1

    toggled = client.patch(f"/api/nodes/{node_id}/enabled", json={"enabled": False})
    assert toggled.status_code == 200, toggled.text
    assert toggled.json()["enabled"] is False
    assert toggled.json()["enabled_override"] is True

    third = client.post(
        f"/api/vps/panels/{panel_id}/inbounds/1/import-nodes"
    )
    assert third.status_code == 200, third.text
    assert third.json()["updated"] == 1
    session.expire_all()
    refreshed = session.get(Node, node_id)
    assert refreshed is not None
    assert refreshed.enabled is False
    assert refreshed.enabled_override is True

    operations = client.get(f"/api/vps/servers/{server['id']}/operations").json()
    assert operations[0]["action"] == "inbound_import_nodes"
    assert operations[0]["result"]["added"] == 0
    assert secret_uuid not in str(operations)


def test_update_panel_entry(client, ssh_stub, monkeypatch) -> None:
    from app.services.vps import service as vps_service

    monkeypatch.setattr(vps_service, "XuiPanelClient", FakePanelClient)
    server = _create_server(client, name="panel-edit")
    adopt = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "port": 2053,
            "web_base_path": "/",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
            "access_mode": "tunnel",
        },
    )
    assert adopt.status_code == 201, adopt.text
    panel_id = adopt.json()["id"]

    response = client.patch(
        f"/api/vps/panels/{panel_id}",
        json={"domain": "panel-new.example.com", "scheme": "https", "access_mode": "public"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["domain"] == "panel-new.example.com"
    assert response.json()["scheme"] == "https"
    assert response.json()["access_mode"] == "public"


def test_panel_node_sync_marks_missing_then_cleanup(
    client, ssh_stub, monkeypatch, session
) -> None:
    from sqlalchemy import select

    from app.models.node import Node
    from app.services.vps import service as vps_service

    monkeypatch.setattr(vps_service, "XuiPanelClient", FakePanelClient)
    server = _create_server(client, name="panel-sync", node_host="node.example.com")
    assert server["node_host"] == "node.example.com"
    clients = [
        {"id": "11111111-2222-4333-8444-555555555555", "email": "alice", "enable": True},
        {"id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "email": "bob", "enable": True},
    ]
    FakePanelClient.inbound = {
        "id": 9,
        "remark": "edge",
        "protocol": "vless",
        "port": 8443,
        "listen": "",
        "enable": True,
        "settings": {"clients": clients, "decryption": "none"},
        "streamSettings": {"network": "tcp", "security": "none"},
        "sniffing": {},
    }
    adopt = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "port": 2053,
            "web_base_path": "/",
            "domain": "panel.example.com",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
            "access_mode": "tunnel",
        },
    )
    assert adopt.status_code == 201, adopt.text
    panel_id = adopt.json()["id"]

    imported = client.post(f"/api/vps/panels/{panel_id}/inbounds/9/import-nodes")
    assert imported.status_code == 200, imported.text
    assert imported.json()["added"] == 2
    assert {node.server for node in session.scalars(select(Node)).all()} == {"node.example.com"}

    FakePanelClient.inbound["settings"]["clients"] = clients[:1]
    synced = client.post(f"/api/vps/panels/{panel_id}/nodes/sync")
    assert synced.status_code == 200, synced.text
    assert synced.json()["updated"] == 1
    assert synced.json()["missing"] == 1
    bob = session.scalar(select(Node).where(Node.client_email == "bob"))
    assert bob is not None and bob.sync_state == "missing"

    FakePanelClient.inbound["settings"]["clients"] = []
    synced_empty = client.post(f"/api/vps/panels/{panel_id}/nodes/sync")
    assert synced_empty.status_code == 200, synced_empty.text
    assert synced_empty.json()["updated"] == 0
    assert synced_empty.json()["missing"] == 2
    alice = session.scalar(select(Node).where(Node.client_email == "alice"))
    assert alice is not None and alice.sync_state == "missing"

    cleaned = client.post(f"/api/vps/panels/{panel_id}/nodes/cleanup")
    assert cleaned.status_code == 200, cleaned.text
    assert cleaned.json()["deleted"] == 2
    remaining = session.scalars(select(Node)).all()
    assert remaining == []


def test_import_unsupported_inbound_protocol_returns_clear_error(
    client, ssh_stub, monkeypatch
) -> None:
    from app.services.vps import service as vps_service

    monkeypatch.setattr(vps_service, "XuiPanelClient", FakePanelClient)
    server = _create_server(client)
    FakePanelClient.inbound = {
        "id": 7,
        "remark": "wg",
        "protocol": "wireguard",
        "port": 51820,
        "enable": True,
        "settings": {"peers": [{"publicKey": "secret"}]},
        "streamSettings": {},
        "sniffing": {},
    }
    adopt = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "port": 2053,
            "web_base_path": "/abcd1234",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
            "access_mode": "tunnel",
        },
    )
    assert adopt.status_code == 201, adopt.text
    panel_id = adopt.json()["id"]

    response = client.post(f"/api/vps/panels/{panel_id}/inbounds/7/import-nodes")
    assert response.status_code == 422
    assert "暂不支持导入节点管理" in response.text


def test_node_generator_options_marks_anytls_unavailable(
    client, ssh_stub, monkeypatch
) -> None:
    from app.services.vps import service as vps_service

    monkeypatch.setattr(vps_service, "XuiPanelClient", FakePanelClient)
    server = _create_server(client, name="generator-options")
    adopt = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "port": 2053,
            "web_base_path": "/",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
            "access_mode": "tunnel",
        },
    )
    assert adopt.status_code == 201, adopt.text

    saved = client.put(
        "/api/system/deepseek",
        json={
            "api_key": "unit-test-deepseek-key",
            "base_url": "https://api.deepseek.com",
            "model": "deepseek-chat",
            "timeout": 20,
        },
    )
    assert saved.status_code == 200, saved.text

    response = client.get(f"/api/vps/panels/{adopt.json()['id']}/node-generator")
    assert response.status_code == 200, response.text
    body = response.json()
    presets = {item["id"]: item for item in body["presets"]}
    assert presets["vless-reality"]["available"] is True
    assert presets["hysteria2"]["available"] is True
    assert presets["anytls"]["available"] is False
    assert "S-UI" in presets["anytls"]["reason"]
    assert body["ai_configured"] is True
    assert body["ai_model"] == "deepseek-chat"


def test_generate_node_creates_inbound_and_imports_to_manager(
    client, ssh_stub, monkeypatch, session
) -> None:
    from sqlalchemy import select

    from app.models.node import Node
    from app.services.vps import service as vps_service

    monkeypatch.setattr(vps_service, "XuiPanelClient", FakePanelClient)
    server = _create_server(client, name="generator-create")
    adopt = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "port": 2053,
            "web_base_path": "/",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
            "access_mode": "tunnel",
        },
    )
    assert adopt.status_code == 201, adopt.text
    panel_id = adopt.json()["id"]

    response = client.post(
        f"/api/vps/panels/{panel_id}/node-generator",
        json={"preset": "vless-reality", "import_to_nodes": True, "remark": "auto-edge"},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["preset"] == "vless-reality"
    assert body["protocol"] == "vless"
    assert body["source"] == "local"
    assert body["remark"] == "auto-edge"
    assert body["share_links"][0].startswith("vless://")
    assert body["import_result"]["added"] == 1

    node = session.scalar(select(Node))
    assert node is not None
    assert node.protocol == "vless"
    assert node.port == body["port"]
    assert node.params["reality_public_key"]
    assert node.params["support_x25519_mlkem768"] is True

    operations = client.get(f"/api/vps/servers/{server['id']}/operations").json()
    assert operations[0]["action"] == "inbound_generate"
    serialized = str(operations)
    assert body["share_links"][0] not in serialized
    assert "privateKey" not in serialized


def test_generate_anytls_is_rejected_without_panel_mutation(
    client, ssh_stub, monkeypatch
) -> None:
    from app.services.vps import service as vps_service

    monkeypatch.setattr(vps_service, "XuiPanelClient", FakePanelClient)
    server = _create_server(client, name="generator-anytls")
    adopt = client.post(
        f"/api/vps/servers/{server['id']}/panels/adopt",
        json={
            "port": 2053,
            "web_base_path": "/",
            "username": PANEL_USER,
            "password": PANEL_PASSWORD,
            "access_mode": "tunnel",
        },
    )
    assert adopt.status_code == 201, adopt.text
    panel_id = adopt.json()["id"]

    response = client.post(
        f"/api/vps/panels/{panel_id}/node-generator",
        json={"preset": "anytls", "import_to_nodes": True},
    )
    assert response.status_code == 422, response.text
    assert "AnyTLS" in response.text
    assert not any(call[0] == "add" for call in FakePanelClient.calls)


def _terminal_token(client) -> str:
    header = client.headers.get("Authorization", "")
    return header.split(" ", 1)[1]


def test_terminal_websocket_streams_interactive_shell(client, ssh_stub, session) -> None:
    server = _create_server(client, name="terminal")
    url = f"/api/vps/servers/{server['id']}/terminal?cols=100&rows=30"

    with client.websocket_connect(url, subprotocols=["proxyhub.v1", _terminal_token(client)]) as ws:
        assert ws.accepted_subprotocol == "proxyhub.v1"
        assert ws.receive_json() == {"type": "status", "state": "connecting"}
        assert ws.receive_json() == {"type": "ready"}

        shell = ssh_stub["sessions"][-1].shell  # type: ignore[index,union-attr]

        ws.send_bytes(b"echo hi\n")
        ws.send_text(json.dumps({"type": "resize", "cols": 120, "rows": 40}))
        for _ in range(200):
            if shell.resizes and bytes(shell.sent) == b"echo hi\n":
                break
            time.sleep(0.01)
        assert bytes(shell.sent) == b"echo hi\n"
        assert shell.resizes[-1] == (120, 40)

        shell.feed(b"hi\r\n")
        assert ws.receive_bytes() == b"hi\r\n"

        ws.send_bytes(b"exit\n")
        assert ws.receive_bytes() == b"bye\r\n"
        assert ws.receive_json() == {"type": "exit", "code": 0}

    rows = session.execute(
        text(
            "SELECT action, status, error FROM vps_operations "
            "WHERE server_id = :id AND action = 'ssh_terminal'"
        ),
        {"id": server["id"]},
    ).all()
    assert rows
    assert rows[-1][1] == "succeeded"
    assert rows[-1][2] is None


def test_terminal_rejects_missing_or_invalid_token(client) -> None:
    server = _create_server(client, name="terminal-auth")
    url = f"/api/vps/servers/{server['id']}/terminal"

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(url, subprotocols=["proxyhub.v1"]):
            pass

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(url, subprotocols=["proxyhub.v1", "ph1.invalid.token"]):
            pass


def test_terminal_reports_ssh_connection_error(client, ssh_stub) -> None:
    server = _create_server(client, name="terminal-error")
    ssh_stub["error"] = SshConnectionError("测试连接失败")

    url = f"/api/vps/servers/{server['id']}/terminal"
    with client.websocket_connect(url, subprotocols=["proxyhub.v1", _terminal_token(client)]) as ws:
        assert ws.receive_json()["type"] == "status"
        message = ws.receive_json()
        assert message["type"] == "error"
        assert "测试连接失败" in message["message"]
