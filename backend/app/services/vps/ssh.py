"""SSH 连接、命令执行与端口隧道。

设计要点：

* **TOFU 主机指纹**：首次连接记录 SHA256 指纹；之后指纹不一致时关闭连接并抛
  :class:`~app.services.vps.errors.SshHostKeyMismatchError`，绝不"自动接受"新主机密钥。
* **命令执行有上限**：单次输出最多读取 :data:`MAX_OUTPUT_BYTES`，超时抛错，
  不会把远端日志整段拉回内存。
* **隧道**：面板只监听 ``127.0.0.1`` 时，通过 ``direct-tcpip`` 建立本地回环转发，
  再用标准 HTTPS 客户端访问，避免把面板端口暴露到公网。

测试通过 :func:`set_session_opener` 替换连接实现，不会访问真实网络。
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import logging
import posixpath
import re
import shlex
import socket
import stat
import threading
import time
import uuid
from dataclasses import dataclass
from io import BytesIO, StringIO
from typing import BinaryIO, Callable, Iterator, Protocol

import paramiko

from app.services.vps.errors import (
    RemoteCommandError,
    RemoteFileListError,
    RemoteUploadConflict,
    RemoteUploadError,
    SshConnectionError,
    SshHostKeyMismatchError,
)

logger = logging.getLogger(__name__)

MAX_OUTPUT_BYTES = 256 * 1024
MAX_STDERR_BYTES = 64 * 1024
UPLOAD_CHUNK_SIZE = 1024 * 1024
DEFAULT_CONNECT_TIMEOUT = 15.0
DEFAULT_COMMAND_TIMEOUT = 120.0
PROXY_TYPES = frozenset({"socks5", "http"})

_ANSI_RE = re.compile(r"\x1B(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1B\\)|[@-_])")


@dataclass(frozen=True)
class SshProxy:
    """SSH 连接使用的本地 SOCKS5 或 HTTP CONNECT 代理。"""

    kind: str
    host: str
    port: int
    username: str | None = None
    password: str | None = None


@dataclass(frozen=True)
class SshTarget:
    """一次 SSH 连接所需的全部信息。"""

    host: str
    port: int
    username: str
    password: str | None = None
    private_key: str | None = None
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    proxy: SshProxy | None = None


@dataclass(frozen=True)
class CommandResult:
    exit_code: int
    stdout: str
    stderr: str
    truncated: bool = False
    duration_ms: int = 0

    @property
    def ok(self) -> bool:
        return self.exit_code == 0


@dataclass(frozen=True)
class UploadResult:
    """一次 SFTP 流式上传的结果（不包含文件内容）。"""

    remote_path: str
    size: int
    sha256: str
    mode: int
    backup_path: str | None = None
    duration_ms: int = 0


@dataclass(frozen=True)
class RemoteFileEntry:
    """SFTP 目录中的一项（不包含文件内容）。"""

    name: str
    path: str
    kind: str
    size: int = 0
    mode: int | None = None
    modified_ts: int | None = None
    is_symlink: bool = False


@dataclass(frozen=True)
class DirectoryListing:
    path: str
    entries: tuple[RemoteFileEntry, ...]
    truncated: bool = False
    home: str = ""


class SshSession(Protocol):
    """SSH 会话接口；测试替身只需实现这几个方法。"""

    host_key_fingerprint: str
    host_key_algorithm: str

    def run(
        self,
        command: str,
        timeout: float = DEFAULT_COMMAND_TIMEOUT,
        *,
        cwd: str | None = None,
        use_pty: bool = False,
        login_shell: bool = False,
    ) -> CommandResult: ...

    def upload(self, content: bytes, remote_path: str, mode: int = 0o600) -> None: ...

    def upload_stream(
        self,
        source: BinaryIO,
        remote_path: str,
        *,
        mode: int = 0o644,
        overwrite: bool = True,
        create_parents: bool = False,
        backup_existing: bool = False,
        verify: bool = True,
        timeout: float = DEFAULT_COMMAND_TIMEOUT,
    ) -> UploadResult: ...

    def list_directory(
        self,
        remote_path: str,
        *,
        show_hidden: bool = True,
        limit: int = 2000,
    ) -> DirectoryListing: ...

    def open_tunnel(self, remote_host: str, remote_port: int) -> "LocalTunnel": ...

    def open_shell(
        self,
        *,
        term: str = "xterm-256color",
        width: int = 120,
        height: int = 32,
    ) -> "ShellChannel": ...

    def close(self) -> None: ...


class ShellChannel(Protocol):
    """交互式 Shell 通道（``paramiko.Channel`` 的最小子集）。"""

    closed: bool

    def recv(self, nbytes: int) -> bytes: ...

    def send(self, data: bytes) -> int: ...

    def resize_pty(self, width: int = 80, height: int = 24) -> None: ...

    def recv_exit_status(self) -> int: ...

    def exit_status_ready(self) -> bool: ...

    def close(self) -> None: ...


def fingerprint_of(key: paramiko.PKey) -> str:
    """与 ``ssh-keygen -lf`` 一致的 SHA256 指纹格式。"""

    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


class LocalTunnel:
    """把本地随机端口转发到远端 ``host:port`` 的单连接隧道。"""

    def __init__(self, transport: paramiko.Transport, remote: tuple[str, int]) -> None:
        self._transport = transport
        self._remote = remote
        self._closed = threading.Event()
        self._connections: list[socket.socket] = []
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(2)
        self._listener.settimeout(10.0)
        self.port = int(self._listener.getsockname()[1])
        self._thread = threading.Thread(target=self._serve, name="vps-tunnel", daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._closed.is_set():
            try:
                conn, peer = self._listener.accept()
            except OSError:
                return
            self._connections.append(conn)
            try:
                channel = self._transport.open_channel(
                    "direct-tcpip", self._remote, peer, timeout=15.0
                )
            except Exception:  # noqa: BLE001 - 单次转发失败不应终止隧道
                conn.close()
                continue
            threading.Thread(
                target=self._pump, args=(conn, channel), name="vps-tunnel-c2s", daemon=True
            ).start()
            threading.Thread(
                target=self._pump, args=(channel, conn), name="vps-tunnel-s2c", daemon=True
            ).start()

    @staticmethod
    def _pump(src, dst) -> None:
        try:
            while True:
                data = src.recv(32768)
                if not data:
                    break
                dst.sendall(data)
        except Exception:  # noqa: BLE001 - 连接关闭属正常路径
            pass
        finally:
            try:
                if hasattr(dst, "shutdown_write"):
                    dst.shutdown_write()
                elif hasattr(dst, "shutdown"):
                    dst.shutdown(socket.SHUT_WR)
            except Exception:  # noqa: BLE001
                pass

    def close(self) -> None:
        self._closed.set()
        try:
            self._listener.close()
        except OSError:
            pass
        for conn in self._connections:
            try:
                conn.close()
            except OSError:
                pass
        self._connections.clear()

    def __enter__(self) -> "LocalTunnel":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class _FingerprintPolicy(paramiko.MissingHostKeyPolicy):
    """在认证前拒绝未知或已变化的主机密钥。"""

    def __init__(self, expected: str | None) -> None:
        self.expected = expected

    def missing_host_key(self, client, hostname, key) -> None:
        del client, hostname
        actual = fingerprint_of(key)
        if self.expected and actual != self.expected:
            raise SshHostKeyMismatchError(
                f"SSH 主机指纹已变化（记录值 {self.expected}，本次 {actual}）。"
                "如确认服务器重装或更换了密钥，请在服务器详情页确认新指纹后再试。"
            )
        # expected 为空时是首次连接（TOFU）；匹配时也走这里。


_SOCKS5_ERRORS = {
    0x01: "代理服务器内部错误",
    0x02: "代理规则不允许该连接",
    0x03: "代理网络不可达",
    0x04: "目标主机不可达",
    0x05: "目标端口拒绝连接",
    0x06: "代理连接已过期",
    0x07: "代理不支持 CONNECT 命令",
    0x08: "代理不支持目标地址类型",
}


def _recv_exact(sock: socket.socket, size: int, stage: str) -> bytes:
    data = bytearray()
    while len(data) < size:
        try:
            chunk = sock.recv(size - len(data))
        except socket.timeout as exc:
            raise SshConnectionError(f"SSH 代理握手超时（{stage}）") from exc
        if not chunk:
            raise SshConnectionError(f"SSH 代理在握手阶段断开（{stage}）")
        data.extend(chunk)
    return bytes(data)


def _socks5_destination(host: str, port: int) -> bytes:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        encoded = host.encode("utf-8")
        if not 1 <= len(encoded) <= 255:
            raise SshConnectionError("目标 SSH 主机名过长，无法通过 SOCKS5 代理连接")
        return b"\x03" + bytes([len(encoded)]) + encoded + port.to_bytes(2, "big")
    if address.version == 4:
        return b"\x01" + address.packed + port.to_bytes(2, "big")
    return b"\x04" + address.packed + port.to_bytes(2, "big")


def _socks5_connect(sock: socket.socket, proxy: SshProxy, host: str, port: int) -> None:
    username = (proxy.username or "").strip()
    password = proxy.password or ""
    methods = b"\x00" + (b"\x02" if username else b"")
    sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
    version, method = _recv_exact(sock, 2, "选择认证方式")
    if version != 0x05:
        raise SshConnectionError("SSH 代理返回了非 SOCKS5 响应")
    if method == 0xFF:
        raise SshConnectionError("SSH 代理拒绝可用的认证方式")
    if method == 0x02:
        if not username:
            raise SshConnectionError("SSH 代理要求用户名和密码认证")
        user_bytes = username.encode("utf-8")
        pass_bytes = password.encode("utf-8")
        if len(user_bytes) > 255 or len(pass_bytes) > 255:
            raise SshConnectionError("SOCKS5 代理用户名或密码过长")
        sock.sendall(
            b"\x01"
            + bytes([len(user_bytes)])
            + user_bytes
            + bytes([len(pass_bytes)])
            + pass_bytes
        )
        auth_version, status = _recv_exact(sock, 2, "用户名密码认证")
        if auth_version != 0x01 or status != 0x00:
            raise SshConnectionError("SOCKS5 代理用户名或密码不正确")
    elif method != 0x00:
        raise SshConnectionError("SOCKS5 代理选择了不支持的认证方式")

    sock.sendall(b"\x05\x01\x00" + _socks5_destination(host, port))
    version, result, _reserved, address_type = _recv_exact(sock, 4, "建立目标连接")
    if version != 0x05:
        raise SshConnectionError("SSH 代理返回了无效的 SOCKS5 应答")
    if result != 0x00:
        reason = _SOCKS5_ERRORS.get(result, f"未知错误 0x{result:02x}")
        raise SshConnectionError(f"SOCKS5 代理无法连接目标：{reason}")
    if address_type == 0x01:
        _recv_exact(sock, 4 + 2, "读取绑定地址")
    elif address_type == 0x04:
        _recv_exact(sock, 16 + 2, "读取绑定地址")
    elif address_type == 0x03:
        length = _recv_exact(sock, 1, "读取绑定域名")[0]
        _recv_exact(sock, length + 2, "读取绑定地址")
    else:
        raise SshConnectionError("SOCKS5 代理返回了不支持的绑定地址类型")


def _proxy_authority(host: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _http_connect(sock: socket.socket, proxy: SshProxy, host: str, port: int) -> None:
    authority = _proxy_authority(host, port)
    lines = [f"CONNECT {authority} HTTP/1.1", f"Host: {authority}"]
    if proxy.username:
        credentials = f"{proxy.username}:{proxy.password or ''}".encode("utf-8")
        token = base64.b64encode(credentials).decode("ascii")
        lines.append(f"Proxy-Authorization: Basic {token}")
    lines.extend(["Proxy-Connection: keep-alive", "", ""])
    sock.sendall("\r\n".join(lines).encode("latin-1"))

    response = bytearray()
    while b"\r\n\r\n" not in response:
        if len(response) >= 16384:
            raise SshConnectionError("SSH HTTP 代理响应头过长")
        response.extend(_recv_exact(sock, 1, "读取 HTTP CONNECT 响应"))
    head = bytes(response).split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
    status_line = head.split("\r\n", 1)[0]
    parts = status_line.split(" ", 2)
    try:
        status = int(parts[1])
    except (IndexError, ValueError) as exc:
        raise SshConnectionError("SSH HTTP 代理返回了无效的响应") from exc
    if status != 200:
        reason = parts[2].strip() if len(parts) > 2 else ""
        suffix = f" {reason}" if reason else ""
        raise SshConnectionError(f"SSH HTTP 代理拒绝 CONNECT（HTTP {status}{suffix}）")


def _open_proxy_socket(
    proxy: SshProxy,
    target_host: str,
    target_port: int,
    timeout: float,
) -> socket.socket:
    if proxy.kind not in PROXY_TYPES:
        raise SshConnectionError("SSH 代理类型必须是 socks5 或 http")
    try:
        sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    except OSError as exc:
        raise SshConnectionError(
            f"无法连接 SSH 代理 {proxy.host}:{proxy.port}：{_safe_message(exc)}"
        ) from exc
    try:
        sock.settimeout(timeout)
        if proxy.kind == "socks5":
            _socks5_connect(sock, proxy, target_host, target_port)
        else:
            _http_connect(sock, proxy, target_host, target_port)
        sock.settimeout(None)
        return sock
    except Exception:
        sock.close()
        raise


class ParamikoSession:
    """基于 paramiko 的真实实现。"""

    def __init__(self, client: paramiko.SSHClient, key: paramiko.PKey) -> None:
        self._client = client
        self.host_key_fingerprint = fingerprint_of(key)
        self.host_key_algorithm = key.get_name()
        self._key = key

    @classmethod
    def connect(cls, target: SshTarget, expected_fingerprint: str | None = None) -> "ParamikoSession":
        client = paramiko.SSHClient()
        # 在发送任何认证凭据之前校验主机密钥，避免"先登录、后比对"时把
        # 密码或私钥交给伪装成目标服务器的中间人。
        client.set_missing_host_key_policy(_FingerprintPolicy(expected_fingerprint))
        pkey: paramiko.PKey | None = None
        if target.private_key:
            pkey = _load_private_key(target.private_key)

        sock: socket.socket | None = None
        try:
            if target.proxy is not None:
                sock = _open_proxy_socket(
                    target.proxy,
                    target.host,
                    target.port,
                    target.connect_timeout,
                )
            client.connect(
                hostname=target.host,
                port=target.port,
                username=target.username,
                password=target.password if pkey is None else None,
                pkey=pkey,
                sock=sock,
                timeout=target.connect_timeout,
                banner_timeout=target.connect_timeout,
                auth_timeout=target.connect_timeout,
                look_for_keys=False,
                allow_agent=False,
            )
        except paramiko.AuthenticationException as exc:
            if sock is not None:
                sock.close()
            client.close()
            raise SshConnectionError("SSH 认证失败，请检查用户名、密码或私钥") from exc
        except SshHostKeyMismatchError:
            if sock is not None:
                sock.close()
            client.close()
            raise
        except SshConnectionError:
            if sock is not None:
                sock.close()
            client.close()
            raise
        except Exception as exc:  # noqa: BLE001 - 网络/OA/密钥格式错误统一收敛
            if sock is not None:
                sock.close()
            client.close()
            raise SshConnectionError(f"无法连接 SSH 服务：{_safe_message(exc)}") from exc

        transport = client.get_transport()
        if transport is None or transport.get_remote_server_key() is None:
            if sock is not None:
                sock.close()
            client.close()
            raise SshConnectionError("SSH 握手未返回主机密钥")
        return cls(client, transport.get_remote_server_key())

    def run(
        self,
        command: str,
        timeout: float = DEFAULT_COMMAND_TIMEOUT,
        *,
        cwd: str | None = None,
        use_pty: bool = False,
        login_shell: bool = False,
    ) -> CommandResult:
        transport = self._client.get_transport()
        if transport is None or not transport.is_active():
            raise SshConnectionError("SSH 连接已断开")
        started = time.monotonic()
        actual = _build_command(command, cwd=cwd, login_shell=login_shell)
        try:
            _stdin, stdout, _stderr = self._client.exec_command(
                actual, timeout=timeout, get_pty=use_pty
            )
            channel = stdout.channel
            out_buf, err_buf, truncated = _drain_channel(channel, timeout)
            try:
                exit_code = channel.recv_exit_status()
            except Exception:  # noqa: BLE001 - 通道异常关闭时退回 -1，保留已有输出
                exit_code = -1
        except RemoteCommandError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise RemoteCommandError(f"远端命令执行失败：{_safe_message(exc)}") from exc
        elapsed = time.monotonic() - started
        logger.debug("SSH 命令完成（%.1fs，exit=%s）：%s", elapsed, exit_code, _short_command(command))
        stdout_text = _strip_ansi(out_buf.decode("utf-8", errors="replace"))
        stderr_text = _strip_ansi(err_buf.decode("utf-8", errors="replace"))
        if use_pty:
            stdout_text = stdout_text.replace("\r\n", "\n").replace("\r", "\n")
            stderr_text = stderr_text.replace("\r\n", "\n").replace("\r", "\n")
        return CommandResult(
            exit_code=exit_code,
            stdout=stdout_text,
            stderr=stderr_text,
            truncated=truncated,
            duration_ms=int(elapsed * 1000),
        )

    def upload(self, content: bytes, remote_path: str, mode: int = 0o600) -> None:
        try:
            sftp = self._client.open_sftp()
        except Exception as exc:  # noqa: BLE001
            raise RemoteCommandError(f"无法打开 SFTP 通道：{_safe_message(exc)}") from exc
        try:
            sftp.putfo(BytesIO(content), remote_path)
            sftp.chmod(remote_path, mode)
        except Exception as exc:  # noqa: BLE001
            raise RemoteCommandError(f"上传文件失败：{_safe_message(exc)}") from exc
        finally:
            sftp.close()

    def open_shell(
        self,
        *,
        term: str = "xterm-256color",
        width: int = 120,
        height: int = 32,
    ) -> ShellChannel:
        """打开持久 PTY 交互式 Shell，返回原始字节通道。

        通道设置为 50ms 超时：读线程需要周期性回到循环处理键盘输入与窗口
        尺寸变化。``recv()`` 无数据时抛出的 ``socket.timeout`` 由调用方忽略。
        """

        transport = self._client.get_transport()
        if transport is None or not transport.is_active():
            raise SshConnectionError("SSH 连接已断开")
        safe_term = term if re.fullmatch(r"[A-Za-z0-9._-]{1,32}", term or "") else "xterm-256color"
        safe_width = max(2, min(int(width), 1000))
        safe_height = max(2, min(int(height), 400))
        try:
            channel = transport.open_session()
            channel.get_pty(term=safe_term, width=safe_width, height=safe_height)
            channel.invoke_shell()
        except Exception as exc:  # noqa: BLE001 - 统一收敛为可展示的连接错误
            raise SshConnectionError(f"无法打开交互式终端：{_safe_message(exc)}") from exc
        channel.settimeout(0.05)
        return channel

    def upload_stream(
        self,
        source: BinaryIO,
        remote_path: str,
        *,
        mode: int = 0o644,
        overwrite: bool = True,
        create_parents: bool = False,
        backup_existing: bool = False,
        verify: bool = True,
        timeout: float = DEFAULT_COMMAND_TIMEOUT,
    ) -> UploadResult:
        """把文件流直接写入远端临时文件，校验后原子替换目标文件。

        不会把整个文件读入内存，也不在 ProxyHub 本地落临时文件。
        """

        started = time.monotonic()
        parent = posixpath.dirname(remote_path) or "/"
        temp_path = f"{remote_path}.proxyhub-{uuid.uuid4().hex}.part"
        if create_parents:
            self.run(f"mkdir -p -- {shlex.quote(parent)}", timeout=max(60.0, timeout))

        try:
            sftp = self._client.open_sftp()
        except Exception as exc:  # noqa: BLE001
            raise RemoteUploadError(
                f"无法打开 SFTP 通道，服务器可能未启用 SFTP：{_safe_message(exc)}"
            ) from exc

        exists = False
        backup_path: str | None = None
        try:
            try:
                sftp.stat(remote_path)
                exists = True
            except IOError:
                exists = False

            if exists and not overwrite:
                raise RemoteUploadConflict(f"目标文件已存在：{remote_path}")

            hasher = hashlib.sha256()
            size = 0
            handle = sftp.open(temp_path, "wb")
            try:
                try:
                    handle.set_pipelined(True)
                except Exception:  # noqa: BLE001 - 老版本 paramiko 不支持时忽略
                    pass
                while True:
                    chunk = source.read(UPLOAD_CHUNK_SIZE)
                    if not chunk:
                        break
                    if isinstance(chunk, str):
                        chunk = chunk.encode("utf-8")
                    handle.write(chunk)
                    hasher.update(chunk)
                    size += len(chunk)
            finally:
                handle.close()

            sftp.chmod(temp_path, mode)

            if exists and backup_existing:
                stamp = time.strftime("%Y%m%d%H%M%S")
                backup_path = f"{remote_path}.bak-{stamp}"
                backup = self.run(
                    f"cp -a -- {shlex.quote(remote_path)} {shlex.quote(backup_path)}",
                    timeout=max(120.0, timeout),
                )
                if not backup.ok:
                    raise RemoteUploadError(
                        f"覆盖前备份失败：{(backup.stderr or backup.stdout).strip()[:300]}"
                    )

            moved = self.run(
                f"mv -f -- {shlex.quote(temp_path)} {shlex.quote(remote_path)}",
                timeout=max(60.0, timeout),
            )
            if not moved.ok:
                raise RemoteUploadError(
                    f"替换目标文件失败：{(moved.stderr or moved.stdout).strip()[:300]}"
                )

            if verify:
                checked = self.run(
                    f"sha256sum -- {shlex.quote(remote_path)} | awk '{{print $1}}'",
                    timeout=max(120.0, timeout),
                )
                actual = checked.stdout.strip().splitlines()[-1] if checked.stdout.strip() else ""
                if not checked.ok or actual != hasher.hexdigest():
                    raise RemoteUploadError(
                        f"上传校验失败（期望 {hasher.hexdigest()[:12]}…，实际 {actual[:12] or '空'}）"
                    )

            return UploadResult(
                remote_path=remote_path,
                size=size,
                sha256=hasher.hexdigest(),
                mode=mode,
                backup_path=backup_path,
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        except (RemoteUploadConflict, RemoteUploadError):
            raise
        except Exception as exc:  # noqa: BLE001
            raise RemoteUploadError(f"上传文件失败：{_safe_message(exc)}") from exc
        finally:
            try:
                sftp.remove(temp_path)
            except Exception:  # noqa: BLE001 - 已成功 mv 时临时文件不存在
                pass
            try:
                sftp.close()
            except Exception:  # noqa: BLE001
                pass

    def list_directory(
        self,
        remote_path: str,
        *,
        show_hidden: bool = True,
        limit: int = 2000,
    ) -> DirectoryListing:
        """列出远端目录，目录在前，名称不区分大小写排序。"""

        try:
            sftp = self._client.open_sftp()
        except Exception as exc:  # noqa: BLE001
            raise RemoteFileListError(
                f"无法打开 SFTP 通道，服务器可能未启用 SFTP：{_safe_message(exc)}"
            ) from exc
        try:
            # 允许 "." 或空字符串表示登录用户主目录；统一成绝对路径，
            # 便于前端直接复用响应中的 path 作为上传目标。
            absolute_path = sftp.normalize(remote_path or ".")
            try:
                home = sftp.normalize(".")
            except OSError:
                home = ""
            attrs = sftp.listdir_attr(absolute_path)
            entries: list[RemoteFileEntry] = []
            for attr in attrs:
                name = str(attr.filename or "")
                if not name or name in (".", ".."):
                    continue
                if not show_hidden and name.startswith("."):
                    continue
                full_path = posixpath.join(absolute_path, name)
                raw_mode = int(attr.st_mode or 0)
                is_symlink = stat.S_ISLNK(raw_mode)
                if is_symlink:
                    kind = "symlink"
                    try:
                        target_mode = int(sftp.stat(full_path).st_mode or 0)
                    except OSError:
                        target_mode = 0
                    if stat.S_ISDIR(target_mode):
                        kind = "directory"
                elif stat.S_ISDIR(raw_mode):
                    kind = "directory"
                elif stat.S_ISREG(raw_mode):
                    kind = "file"
                else:
                    kind = "other"
                entries.append(
                    RemoteFileEntry(
                        name=name,
                        path=full_path,
                        kind=kind,
                        size=max(0, int(attr.st_size or 0)),
                        mode=stat.S_IMODE(raw_mode) if raw_mode else None,
                        modified_ts=int(attr.st_mtime) if attr.st_mtime else None,
                        is_symlink=is_symlink,
                    )
                )
            entries.sort(key=lambda item: (item.kind != "directory", item.name.lower()))
            return DirectoryListing(
                path=absolute_path,
                entries=tuple(entries[:limit]),
                truncated=len(entries) > limit,
                home=home,
            )
        except OSError as exc:
            raise RemoteFileListError(f"无法读取远程目录：{_safe_message(exc)}") from exc
        finally:
            try:
                sftp.close()
            except Exception:  # noqa: BLE001
                pass

    def open_tunnel(self, remote_host: str, remote_port: int) -> LocalTunnel:
        transport = self._client.get_transport()
        if transport is None or not transport.is_active():
            raise SshConnectionError("SSH 连接已断开")
        return LocalTunnel(transport, (remote_host, remote_port))

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:  # noqa: BLE001
            pass


def _drain_channel(channel: paramiko.Channel, timeout: float) -> tuple[bytes, bytes, bool]:
    """持续排空 stdout/stderr，超过上限后丢弃剩余内容，避免远端进程阻塞。"""

    out = bytearray()
    err = bytearray()
    truncated = False
    deadline = time.monotonic() + timeout
    while True:
        progressed = False
        if channel.recv_ready():
            data = channel.recv(65536)
            if data:
                progressed = True
                remaining = MAX_OUTPUT_BYTES - len(out)
                if remaining > 0:
                    out.extend(data[:remaining])
                    if len(data) > remaining:
                        truncated = True
                else:
                    truncated = True
        if channel.recv_stderr_ready():
            data = channel.recv_stderr(65536)
            if data:
                progressed = True
                remaining = MAX_STDERR_BYTES - len(err)
                if remaining > 0:
                    err.extend(data[:remaining])
                    if len(data) > remaining:
                        truncated = True
                else:
                    truncated = True
        if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
            break
        if time.monotonic() > deadline:
            channel.close()
            raise RemoteCommandError(f"远端命令执行超时（>{timeout:.0f}s）")
        if not progressed:
            time.sleep(0.03)
    return bytes(out), bytes(err), truncated


def _build_command(command: str, *, cwd: str | None, login_shell: bool) -> str:
    """按需注入工作目录和登录 shell；整段脚本始终作为一个参数传递。"""

    script = command
    if cwd:
        script = f"cd {shlex.quote(cwd)} && {script}"
    if login_shell:
        script = f"bash -lc {shlex.quote(script)}"
    return script


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _load_private_key(content: str) -> paramiko.PKey:
    last_error: Exception | None = None
    for key_type in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return key_type.from_private_key(StringIO(content))
        except Exception as exc:  # noqa: BLE001 - 逐个类型尝试
            last_error = exc
    raise SshConnectionError(f"无法解析 SSH 私钥：{_safe_message(last_error or '格式不支持')}")


def _safe_message(error: object) -> str:
    text = str(error) or error.__class__.__name__
    return text.replace("\n", " ")[:300]


def _short_command(command: str) -> str:
    return command.replace("\n", " ")[:120]


DefaultOpener = Callable[[SshTarget, str | None], SshSession]


def _paramiko_opener(target: SshTarget, expected_fingerprint: str | None) -> SshSession:
    session = ParamikoSession.connect(target, expected_fingerprint)
    return _verify_fingerprint(session, expected_fingerprint)


def _verify_fingerprint(session: SshSession, expected: str | None) -> SshSession:
    if expected and session.host_key_fingerprint != expected:
        actual = session.host_key_fingerprint
        session.close()
        raise SshHostKeyMismatchError(
            f"SSH 主机指纹已变化（记录值 {expected}，本次 {actual}）。"
            "如确认服务器重装或更换了密钥，请在服务器详情页确认新指纹后再试。"
        )
    return session


_session_opener: DefaultOpener = _paramiko_opener


def set_session_opener(opener: DefaultOpener | None) -> None:
    """替换连接实现（仅用于测试与本地演练）。"""

    global _session_opener
    _session_opener = opener or _paramiko_opener


def open_session(target: SshTarget, expected_fingerprint: str | None = None) -> SshSession:
    return _session_opener(target, expected_fingerprint)


def fingerprint_matches(session: SshSession, expected: str | None) -> bool:
    return not expected or session.host_key_fingerprint == expected


def tunneled_https_connection(
    tunnel: LocalTunnel, *, host_header: str, timeout: float = 15.0
):
    """返回连接到本地隧道端口的 HTTPS 连接对象（懒加载 ssl）。"""

    import http.client
    import ssl

    context = ssl._create_unverified_context()  # noqa: S323 - 面板证书自签名，隧道本身已加密
    conn = http.client.HTTPSConnection("127.0.0.1", tunnel.port, timeout=timeout, context=context)
    conn._proxy_host_header = host_header  # type: ignore[attr-defined]
    return conn


def tunneled_http_connection(tunnel: LocalTunnel, *, timeout: float = 15.0):
    import http.client

    return http.client.HTTPConnection("127.0.0.1", tunnel.port, timeout=timeout)


def iter_lines(text: str) -> Iterator[tuple[str, str]]:
    """解析脚本输出的 ``RESULT_KEY=VALUE`` 行。"""

    for line in text.splitlines():
        if not line.startswith("RESULT_"):
            continue
        key, _, value = line[len("RESULT_") :].partition("=")
        key = key.strip()
        if key:
            yield key, value.strip()
