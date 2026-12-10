"""VPS 管理业务逻辑：探活、预检、面板接管、Inbound 与证书查询。"""

from __future__ import annotations

import logging
import posixpath
import queue
import re
import time
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.redaction import redact_text, safe_error_message
from app.models.mixins import as_utc, utcnow
from app.models.vps import (
    PANEL_KIND_XUI,
    PANEL_KIND_SUI,
    VpsCertificate,
    VpsCertificateStatus,
    VpsOperation,
    VpsOperationStatus,
    VpsPanel,
    VpsPanelStatus,
    VpsServer,
    VpsServerStatus,
)
from app.schemas.vps import (
    InboundGenerateRequest,
    InboundCreate,
    InboundUpdate,
    PanelAdoptRequest,
    PanelLoginRead,
    PreflightCheck,
    PreflightRead,
    VpsCertificateRead,
    VpsCheckRead,
    VpsCommandRead,
    VpsCommandRequest,
    VpsFileEntry,
    VpsFileListRead,
    VpsMetrics,
    VpsPanelRead,
    VpsPanelUpdate,
    VpsServerCreate,
    VpsServerRead,
    VpsServerUpdate,
    VpsUploadRead,
)
from app.db.session import get_session_factory
from app.services.errors import ConflictError, NotFoundError, ValidationError
from app.services import deepseek_service, node_service
from app.services.vps.inbound_nodes import (
    EMPTY_INBOUND_MESSAGE,
    InboundNodeLink,
    InboundNodeImportError,
    build_inbound_node_links,
)
from app.services.vps import node_generator, sui_nodes
from app.services.vps.certificates import (
    ScannedCertificate,
    discover_certificates,
    scan_xui_certificate,
)
from app.services.vps.errors import (
    PanelApiError,
    PanelUnavailableError,
    RemoteUploadError,
    SshHostKeyMismatchError,
)
from app.services.vps.scripts import run_script
from app.services.vps.ssh import SshProxy, SshSession, SshTarget, open_session
from app.services.vps.sui import SuiClientLink, SuiPanelClient
from app.services.vps.xui import XuiPanelClient, build_inbound_payload

logger = logging.getLogger(__name__)


# --------------------------------------------------------------------------
# 连接
# --------------------------------------------------------------------------


def target_for(server: VpsServer) -> SshTarget:
    proxy: SshProxy | None = None
    if server.proxy_enabled:
        if not server.proxy_host or not server.proxy_port:
            raise ValidationError("SSH 代理已启用但代理地址或端口未配置")
        if server.proxy_type not in {"socks5", "http"}:
            raise ValidationError("SSH 代理类型必须是 socks5 或 http")
        proxy = SshProxy(
            kind=server.proxy_type,
            host=server.proxy_host,
            port=server.proxy_port,
            username=server.proxy_username,
            password=server.proxy_password,
        )
    return SshTarget(
        host=server.host,
        port=server.ssh_port,
        username=server.ssh_user,
        password=server.password,
        private_key=server.private_key,
        connect_timeout=get_settings().vps_ssh_timeout,
        proxy=proxy,
    )


def open_server_session(server: VpsServer) -> SshSession:
    return open_session(target_for(server), server.host_key_fingerprint)


def remember_host_key(db: Session, server: VpsServer, session: SshSession) -> None:
    """首次成功连接后立即固化主机指纹，不依赖后续业务命令是否成功。"""

    if server.host_key_fingerprint:
        return
    server.host_key_fingerprint = session.host_key_fingerprint
    server.host_key_algorithm = session.host_key_algorithm
    db.commit()


# --------------------------------------------------------------------------
# SSH 命令控制台与流式上传
# --------------------------------------------------------------------------


UPLOAD_END = object()
UPLOAD_ABORT = object()


class _QueueReader:
    """把异步请求体队列包装成 SFTP 写入线程可读取的二进制流。"""

    def __init__(self, source: "queue.Queue[object]") -> None:
        self._source = source

    def read(self, _size: int = -1) -> bytes:
        item = self._source.get()
        if item is UPLOAD_END:
            return b""
        if item is UPLOAD_ABORT:
            raise RemoteUploadError("客户端中断上传")
        if isinstance(item, BaseException):
            raise item
        if not isinstance(item, bytes):
            raise RemoteUploadError("上传流返回了非二进制数据")
        return item


def _start_operation(
    db: Session, server: VpsServer, action: str, params: dict[str, Any]
) -> VpsOperation:
    operation = VpsOperation(
        server_id=server.id,
        action=action,
        status=VpsOperationStatus.running.value,
        params=params,
        steps=[],
        result={},
        started_at=utcnow(),
    )
    db.add(operation)
    db.commit()
    db.refresh(operation)
    return operation


def _finish_operation(
    db: Session,
    operation: VpsOperation,
    *,
    result: dict[str, Any],
    error: str | None,
    duration_ms: int,
) -> None:
    operation.status = (
        VpsOperationStatus.succeeded.value
        if error is None
        else VpsOperationStatus.failed.value
    )
    operation.result = result
    operation.error = error
    operation.finished_at = utcnow()
    operation.duration_ms = max(0, int(duration_ms))
    db.commit()


def _operation_error(exc: BaseException) -> str:
    message = getattr(exc, "message", None) or str(exc) or exc.__class__.__name__
    return safe_error_message(Exception(str(message)))[:500]


def run_console_command(
    db: Session, server: VpsServer, payload: VpsCommandRequest
) -> VpsCommandRead:
    """在保存的 SSH 连接上执行一条命令，并把结果写入操作审计。"""

    params = {
        "command": redact_text(payload.command)[:2000],
        "cwd": payload.cwd,
        "timeout_seconds": payload.timeout_seconds,
        "use_pty": payload.use_pty,
        "login_shell": payload.login_shell,
    }
    operation = _start_operation(db, server, "ssh_exec", params)
    started = time.monotonic()
    session: SshSession | None = None
    try:
        session = open_server_session(server)
        remember_host_key(db, server, session)
        result = session.run(
            payload.command,
            timeout=float(payload.timeout_seconds),
            cwd=payload.cwd,
            use_pty=payload.use_pty,
            login_shell=payload.login_shell,
        )
        duration_ms = int((time.monotonic() - started) * 1000)
        error = None if result.exit_code == 0 else f"命令退出码 {result.exit_code}"
        _finish_operation(
            db,
            operation,
            result={
                "exit_code": result.exit_code,
                "duration_ms": duration_ms,
                "truncated": result.truncated,
                "stdout_bytes": len(result.stdout.encode("utf-8")),
                "stderr_bytes": len(result.stderr.encode("utf-8")),
            },
            error=error,
            duration_ms=duration_ms,
        )
        return VpsCommandRead(
            operation_id=operation.id,
            exit_code=result.exit_code,
            stdout=result.stdout,
            stderr=result.stderr,
            duration_ms=duration_ms,
            truncated=result.truncated,
        )
    except Exception as exc:
        duration_ms = int((time.monotonic() - started) * 1000)
        _finish_operation(
            db,
            operation,
            result={"duration_ms": duration_ms},
            error=_operation_error(exc),
            duration_ms=duration_ms,
        )
        raise
    finally:
        if session is not None:
            session.close()


def begin_terminal_operation(
    db: Session, server: VpsServer, *, cols: int, rows: int
) -> int:
    """登记一次交互式终端会话；不记录任何终端输入内容。"""

    operation = _start_operation(
        db, server, "ssh_terminal", {"cols": cols, "rows": rows}
    )
    return operation.id


def finish_terminal_operation(
    db: Session,
    operation_id: int | None,
    *,
    result: dict[str, Any],
    error: str | None,
    duration_ms: int,
) -> None:
    if operation_id is None:
        return
    operation = db.get(VpsOperation, operation_id)
    if operation is None:
        return
    _finish_operation(db, operation, result=result, error=error, duration_ms=duration_ms)


def _safe_remote_filename(value: str | None) -> str | None:
    if not value:
        return None
    name = posixpath.basename(value.replace("\\", "/")).strip()
    if not name or name in {".", ".."} or any(ord(char) < 32 for char in name):
        return None
    return name[:255]


def resolve_upload_path(remote_path: str, filename: str | None) -> str:
    path = (remote_path or "").strip()
    if not path:
        raise ValidationError("远程路径不能为空")
    if not path.startswith("/"):
        raise ValidationError("远程路径必须是绝对路径")
    if any(ord(char) < 32 for char in path):
        raise ValidationError("远程路径不能包含控制字符")
    if path.endswith("/"):
        name = _safe_remote_filename(filename)
        if name is None:
            raise ValidationError("远程路径以 / 结尾时需要提供文件名")
        path = posixpath.join(path, name)
    normalized = posixpath.normpath(path)
    if not normalized.startswith("/"):
        raise ValidationError("远程路径必须是绝对路径")
    if len(normalized) > 4096:
        raise ValidationError("远程路径过长")
    return normalized


def parse_upload_mode(value: str) -> int:
    text = (value or "").strip()
    if not re.fullmatch(r"0?[0-7]{3}", text):
        raise ValidationError("文件权限格式不正确，例如 0644")
    mode = int(text, 8)
    if mode > 0o777:
        raise ValidationError("文件权限不能超过 0777")
    return mode


def format_upload_mode(mode: int) -> str:
    return f"0{mode:03o}"


def normalize_remote_dir(path: str) -> str:
    text = (path or "").strip() or "/"
    if not text.startswith("/"):
        raise ValidationError("远程路径必须是绝对路径")
    if any(ord(char) < 32 for char in text):
        raise ValidationError("远程路径不能包含控制字符")
    normalized = posixpath.normpath(text)
    if not normalized.startswith("/"):
        raise ValidationError("远程路径必须是绝对路径")
    if len(normalized) > 4096:
        raise ValidationError("远程路径过长")
    return normalized


def list_remote_files(
    db: Session,
    server: VpsServer,
    path: str,
    *,
    show_hidden: bool = True,
    limit: int = 2000,
) -> VpsFileListRead:
    """通过 SFTP 列出远端目录，供上传路径选择器使用。"""

    requested = (path or "").strip()
    normalized = normalize_remote_dir(requested) if requested else None
    session: SshSession | None = None
    try:
        session = open_server_session(server)
        remember_host_key(db, server, session)
        listing = session.list_directory(normalized or ".", show_hidden=show_hidden, limit=limit)
    finally:
        if session is not None:
            session.close()

    current = listing.path
    parent: str | None
    if current == "/":
        parent = None
    else:
        parent = posixpath.dirname(current) or "/"

    return VpsFileListRead(
        path=current,
        parent=parent,
        home=listing.home or None,
        entries=[
            VpsFileEntry(
                name=item.name,
                path=item.path,
                kind=item.kind,
                size=item.size,
                mode=format_upload_mode(item.mode) if item.mode is not None else None,
                modified_at=(
                    datetime.fromtimestamp(item.modified_ts, tz=timezone.utc)
                    if item.modified_ts is not None
                    else None
                ),
                is_symlink=item.is_symlink,
            )
            for item in listing.entries
        ],
        truncated=listing.truncated,
    )


def begin_upload_operation(
    db: Session,
    server: VpsServer,
    *,
    remote_path: str,
    mode: int,
    overwrite: bool,
    create_parents: bool,
    backup_existing: bool,
    verify: bool,
) -> VpsOperation:
    return _start_operation(
        db,
        server,
        "ssh_upload",
        {
            "remote_path": remote_path,
            "mode": format_upload_mode(mode),
            "overwrite": overwrite,
            "create_parents": create_parents,
            "backup_existing": backup_existing,
            "verify": verify,
        },
    )


def upload_server_stream(
    server_id: int,
    operation_id: int,
    chunks: "queue.Queue[object]",
    *,
    remote_path: str,
    mode: int,
    overwrite: bool,
    create_parents: bool,
    backup_existing: bool,
    verify: bool,
) -> VpsUploadRead:
    """在独立线程中消费上传队列并通过 SFTP 流式写入远端。

    该函数自己创建数据库会话，不能复用请求线程的 Session。
    """

    db = get_session_factory()()
    session: SshSession | None = None
    started = time.monotonic()
    operation: VpsOperation | None = None
    try:
        server = db.get(VpsServer, server_id)
        if server is None:
            raise NotFoundError("服务器不存在")
        operation = db.get(VpsOperation, operation_id)
        if operation is None:
            raise NotFoundError("上传任务不存在")

        session = open_server_session(server)
        remember_host_key(db, server, session)
        result = session.upload_stream(
            _QueueReader(chunks),
            remote_path,
            mode=mode,
            overwrite=overwrite,
            create_parents=create_parents,
            backup_existing=backup_existing,
            verify=verify,
            timeout=3600.0,
        )
        duration_ms = int((time.monotonic() - started) * 1000)
        _finish_operation(
            db,
            operation,
            result={
                "remote_path": result.remote_path,
                "size": result.size,
                "sha256": result.sha256,
                "mode": format_upload_mode(result.mode),
                "backup_path": result.backup_path,
                "duration_ms": duration_ms,
            },
            error=None,
            duration_ms=duration_ms,
        )
        return VpsUploadRead(
            operation_id=operation.id,
            remote_path=result.remote_path,
            size=result.size,
            sha256=result.sha256,
            mode=format_upload_mode(result.mode),
            backup_path=result.backup_path,
            duration_ms=duration_ms,
        )
    except Exception as exc:
        duration_ms = int((time.monotonic() - started) * 1000)
        if operation is not None:
            _finish_operation(
                db,
                operation,
                result={"duration_ms": duration_ms},
                error=_operation_error(exc),
                duration_ms=duration_ms,
            )
        raise
    finally:
        if session is not None:
            session.close()
        db.close()


# --------------------------------------------------------------------------
# 读取模型
# --------------------------------------------------------------------------


def _to_int(value: Any, default: int | None = None) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _to_float(value: Any, default: float | None = None) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def server_read(server: VpsServer, panel_count: int = 0) -> VpsServerRead:
    return VpsServerRead(
        id=server.id,
        name=server.name,
        host=server.host,
        node_host=server.node_host,
        ssh_port=server.ssh_port,
        ssh_user=server.ssh_user,
        auth_method=server.auth_method,
        password_configured=bool(server.password),
        private_key_configured=bool(server.private_key),
        proxy_enabled=server.proxy_enabled,
        proxy_type=server.proxy_type,
        proxy_host=server.proxy_host,
        proxy_port=server.proxy_port,
        proxy_username=server.proxy_username,
        proxy_password_configured=bool(server.proxy_password),
        host_key_fingerprint=server.host_key_fingerprint,
        host_key_algorithm=server.host_key_algorithm,
        status=server.status,
        last_checked_at=server.last_checked_at,
        last_latency_ms=server.last_latency_ms,
        last_error=server.last_error,
        remark=server.remark,
        panel_count=panel_count,
        created_at=server.created_at,
        updated_at=server.updated_at,
    )


def panel_read(panel: VpsPanel) -> VpsPanelRead:
    return VpsPanelRead(
        id=panel.id,
        server_id=panel.server_id,
        kind=panel.kind,
        version=panel.version,
        scheme=panel.scheme,
        port=panel.port,
        web_base_path=panel.web_base_path,
        access_mode=panel.access_mode,
        domain=panel.domain,
        username=panel.username,
        password_configured=bool(panel.password),
        status=panel.status,
        last_login_at=panel.last_login_at,
        last_login_ok=panel.last_login_ok,
        last_error=panel.last_error,
        created_at=panel.created_at,
        updated_at=panel.updated_at,
    )


def panel_node_host(panel: VpsPanel) -> str:
    """节点分享链接使用的地址：服务器覆盖值 > 面板域名 > SSH 主机。"""

    host = (panel.server.node_host or panel.domain or panel.server.host or "").strip()
    if not host:
        raise ValidationError("服务器和面板都没有可用的节点地址")
    return host


def effective_certificate_status(status: str, not_after: datetime | None) -> str:
    """读取时按当前时间重算证书状态，避免只依赖签发时写入的旧状态。"""

    if status == VpsCertificateStatus.failed.value:
        return status
    if not_after is None:
        return VpsCertificateStatus.pending.value
    return certificate_status_for(not_after)


def certificate_read(cert: VpsCertificate) -> VpsCertificateRead:
    days: int | None = None
    not_after = as_utc(cert.not_after)
    if not_after is not None:
        days = (not_after - utcnow()).days
    return VpsCertificateRead(
        id=cert.id,
        server_id=cert.server_id,
        panel_id=cert.panel_id,
        domain=cert.domain,
        purpose=cert.purpose,
        mode=cert.mode,
        provider=cert.provider,
        cert_path=cert.cert_path,
        key_path=cert.key_path,
        issuer=cert.issuer,
        not_before=cert.not_before,
        not_after=cert.not_after,
        fingerprint=cert.fingerprint,
        status=effective_certificate_status(cert.status, not_after),
        auto_renew=cert.auto_renew,
        last_renewed_at=cert.last_renewed_at,
        last_checked_at=cert.last_checked_at,
        last_error=cert.last_error,
        days_remaining=days,
    )


def certificate_status_for(not_after: datetime | None) -> str:
    value = as_utc(not_after)
    if value is None:
        return VpsCertificateStatus.pending.value
    days = (value - utcnow()).days
    if days < 0:
        return VpsCertificateStatus.expired.value
    if days <= 30:
        return VpsCertificateStatus.expiring.value
    return VpsCertificateStatus.active.value


# --------------------------------------------------------------------------
# 服务器 CRUD 与探活
# --------------------------------------------------------------------------


def list_servers(db: Session) -> list[VpsServer]:
    return list(db.scalars(select(VpsServer).order_by(VpsServer.id)).all())


def get_server(db: Session, server_id: int) -> VpsServer:
    server = db.get(VpsServer, server_id)
    if server is None:
        raise NotFoundError("服务器不存在")
    return server


def panel_count(db: Session, server_id: int) -> int:
    return int(
        db.scalar(select(func.count(VpsPanel.id)).where(VpsPanel.server_id == server_id)) or 0
    )


def create_server(db: Session, payload: VpsServerCreate) -> VpsServer:
    exists = db.scalar(select(VpsServer).where(VpsServer.name == payload.name))
    if exists is not None:
        raise ConflictError("服务器名称已存在")
    password = (payload.password or "") if payload.auth_method == "password" else ""
    private_key = (payload.private_key or "").strip() if payload.auth_method == "key" else ""
    server = VpsServer(
        name=payload.name,
        host=payload.host,
        node_host=payload.node_host,
        ssh_port=payload.ssh_port,
        ssh_user=payload.ssh_user,
        auth_method=payload.auth_method,
        password=password or None,
        private_key=private_key or None,
        proxy_enabled=payload.proxy_enabled,
        proxy_type=payload.proxy_type,
        proxy_host=payload.proxy_host,
        proxy_port=payload.proxy_port,
        proxy_username=payload.proxy_username,
        proxy_password=payload.proxy_password or None,
        remark=payload.remark,
        status=VpsServerStatus.unknown.value,
    )
    db.add(server)
    db.commit()
    db.refresh(server)
    return server


def update_server(db: Session, server: VpsServer, payload: VpsServerUpdate) -> VpsServer:
    data = payload.model_dump(exclude_unset=True)
    host_changed = bool(data.get("host") and data["host"] != server.host)

    if "name" in data and data["name"] and data["name"] != server.name:
        exists = db.scalar(select(VpsServer).where(VpsServer.name == data["name"]))
        if exists is not None:
            raise ConflictError("服务器名称已存在")
        server.name = data["name"]
    if "host" in data and data["host"]:
        server.host = data["host"]
        if host_changed:
            # 换机后旧指纹不再适用，重新走一次 TOFU；不能沿用旧主机的信任锚。
            server.host_key_fingerprint = None
            server.host_key_algorithm = None
            server.status = VpsServerStatus.unknown.value
            server.last_checked_at = None
            server.last_latency_ms = None
            server.last_error = None
    if "node_host" in data:
        server.node_host = data["node_host"] or None
    if "ssh_port" in data and data["ssh_port"]:
        server.ssh_port = data["ssh_port"]
    if "ssh_user" in data and data["ssh_user"]:
        server.ssh_user = data["ssh_user"]
    if "auth_method" in data and data["auth_method"]:
        server.auth_method = data["auth_method"]
    if data.get("password"):
        if not str(data["password"]).strip():
            raise ValidationError("SSH 密码不能为空")
        # 密码可能合法地包含首尾空格，不能在保存时 trim。
        server.password = str(data["password"])
        server.private_key = None
        server.auth_method = "password"
    if data.get("private_key"):
        server.private_key = data["private_key"].strip()
        server.password = None
        server.auth_method = "key"
    if "proxy_enabled" in data and data["proxy_enabled"] is not None:
        server.proxy_enabled = bool(data["proxy_enabled"])
    if "proxy_type" in data and data["proxy_type"] is not None:
        server.proxy_type = data["proxy_type"]
    if "proxy_host" in data:
        server.proxy_host = data["proxy_host"] or None
    if "proxy_port" in data:
        server.proxy_port = data["proxy_port"]
    if "proxy_username" in data:
        server.proxy_username = data["proxy_username"] or None
        if not server.proxy_username:
            server.proxy_password = None
    if data.get("proxy_password"):
        server.proxy_password = str(data["proxy_password"])
    if "remark" in data:
        server.remark = data["remark"]

    if server.auth_method == "password" and not server.password:
        raise ValidationError("密码认证需要配置 SSH 密码")
    if server.auth_method == "key" and not server.private_key:
        raise ValidationError("密钥认证需要配置 SSH 私钥")
    if server.proxy_enabled:
        if not server.proxy_host or not server.proxy_port:
            raise ValidationError("启用 SSH 代理后需要填写代理地址和端口")
        if server.proxy_type not in {"socks5", "http"}:
            raise ValidationError("SSH 代理类型必须是 socks5 或 http")
        if server.proxy_password and not server.proxy_username:
            raise ValidationError("填写代理密码时需要同时填写代理用户名")

    db.commit()
    db.refresh(server)

    if payload.confirm_host_key:
        confirm_host_key(db, server)
    return server


def delete_server(db: Session, server: VpsServer) -> None:
    for panel in list(server.panels):
        node_service.mark_panel_nodes_orphaned(db, panel.id)
    db.delete(server)
    db.commit()


def check_server(db: Session, server: VpsServer) -> VpsCheckRead:
    started = time.monotonic()
    try:
        session = open_server_session(server)
        remember_host_key(db, server, session)
    except SshHostKeyMismatchError:
        raise
    except Exception as exc:  # noqa: BLE001 - 连接失败统一返回 offline
        message = getattr(exc, "message", str(exc))[:300]
        server.status = VpsServerStatus.offline.value
        server.last_checked_at = utcnow()
        server.last_latency_ms = None
        server.last_error = message
        db.commit()
        return VpsCheckRead(
            status=server.status,
            latency_ms=None,
            host_key_fingerprint=server.host_key_fingerprint,
            host_key_algorithm=server.host_key_algorithm,
            host_key_changed=False,
            metrics=None,
            error=message,
        )

    try:
        result = run_script(session, "sysinfo", timeout=45)
        latency_ms = int((time.monotonic() - started) * 1000)
        data = result.data
        metrics = VpsMetrics(
            hostname=data.get("hostname"),
            os=data.get("os"),
            kernel=data.get("kernel"),
            arch=data.get("arch"),
            cpu_cores=_to_int(data.get("cpu_cores")),
            load1=_to_float(data.get("load1")),
            memory_total_mb=_to_int(data.get("mem_total_mb")),
            memory_used_mb=_to_int(data.get("mem_used_mb")),
            disk_total_mb=_to_int(data.get("disk_total_mb")),
            disk_used_mb=_to_int(data.get("disk_used_mb")),
            uptime_seconds=_to_int(data.get("uptime_seconds")),
        )
        server.status = VpsServerStatus.online.value
        server.last_checked_at = utcnow()
        server.last_latency_ms = latency_ms
        server.last_error = None
        db.commit()
        return VpsCheckRead(
            status=server.status,
            latency_ms=latency_ms,
            host_key_fingerprint=server.host_key_fingerprint,
            host_key_algorithm=server.host_key_algorithm,
            host_key_changed=False,
            metrics=metrics,
            error=None,
        )
    except Exception as exc:  # noqa: BLE001
        message = getattr(exc, "message", str(exc))[:300]
        server.status = VpsServerStatus.offline.value
        server.last_checked_at = utcnow()
        server.last_latency_ms = None
        server.last_error = message
        db.commit()
        return VpsCheckRead(
            status=server.status,
            latency_ms=None,
            host_key_fingerprint=server.host_key_fingerprint,
            host_key_algorithm=server.host_key_algorithm,
            host_key_changed=False,
            metrics=None,
            error=message,
        )
    finally:
        session.close()


def confirm_host_key(db: Session, server: VpsServer) -> VpsCheckRead:
    """人工确认后重新记录当前主机指纹。"""

    session = open_session(target_for(server), None)
    try:
        server.host_key_fingerprint = session.host_key_fingerprint
        server.host_key_algorithm = session.host_key_algorithm
        server.last_error = None
        db.commit()
        return VpsCheckRead(
            status=server.status,
            latency_ms=server.last_latency_ms,
            host_key_fingerprint=server.host_key_fingerprint,
            host_key_algorithm=server.host_key_algorithm,
            host_key_changed=True,
        )
    finally:
        session.close()


# --------------------------------------------------------------------------
# 预检
# --------------------------------------------------------------------------


def preflight(
    db: Session,
    server: VpsServer,
    *,
    domain: str | None,
    panel_port: int,
    panel_kind: str = PANEL_KIND_XUI,
) -> PreflightRead:
    session = open_server_session(server)
    try:
        remember_host_key(db, server, session)
        result = run_script(
            session,
            "preflight",
            {
                "DOMAIN": domain or "",
                "PANEL_PORT": str(panel_port),
                "PANEL_KIND": panel_kind,
            },
            timeout=90,
        )
    finally:
        session.close()

    data = result.data
    checks = build_preflight_checks(data, domain, panel_kind=panel_kind)
    ready = all(check.ok for check in checks if check.fatal)
    return PreflightRead(
        ready=ready,
        platform=data.get("platform"),
        checks=checks,
        error=None,
    )


def build_preflight_checks(
    data: dict[str, str],
    domain: str | None,
    *,
    panel_kind: str = PANEL_KIND_XUI,
) -> list[PreflightCheck]:
    checks: list[PreflightCheck] = []
    is_sui = panel_kind == PANEL_KIND_SUI
    panel_label = "S-UI" if is_sui else "3x-ui"

    platform = data.get("platform") or "未知系统"
    arch = data.get("arch") or "unknown"
    checks.append(
        PreflightCheck(
            key="platform",
            label="操作系统与架构",
            ok=arch in ("amd64", "arm64", "armv7"),
            detail=f"{platform} / {arch}",
        )
    )

    systemd = data.get("systemd") == "1"
    checks.append(
        PreflightCheck(
            key="systemd",
            label="systemd 可用",
            ok=systemd,
            detail="用于托管面板服务与证书续期定时器" if systemd else "未检测到 systemd，无法安装服务",
        )
    )

    missing_tools = data.get("tools_missing") or ""
    checks.append(
        PreflightCheck(
            key="tools",
            label="安装所需命令",
            ok=not missing_tools,
            detail=(
                f"缺少：{missing_tools}"
                if missing_tools
                else "bash / curl / tar / sha256sum / openssl 等命令齐全"
            ),
        )
    )

    mem = _to_int(data.get("mem_total_mb"), 0) or 0
    checks.append(
        PreflightCheck(
            key="memory",
            label="内存容量",
            ok=mem >= 256,
            detail=f"{mem} MB（建议 ≥512 MB）",
        )
    )

    disk = _to_int(data.get("disk_free_mb"), 0) or 0
    checks.append(
        PreflightCheck(
            key="disk",
            label="根分区可用空间",
            ok=disk >= 1024,
            detail=f"{disk} MB（安装包约 83 MB，解压后约 200 MB）",
        )
    )

    if is_sui:
        existing = data.get("existing_sui") == "1"
        existing_version = data.get("existing_sui_version") or "版本未知"
    else:
        existing = data.get("existing_xui") == "1"
        existing_version = data.get("existing_version") or "版本未知"
    port_free = data.get("port_free") == "1"
    checks.append(
        PreflightCheck(
            key="port",
            label="面板端口可用",
            ok=port_free or existing,
            detail=(
                f"端口 {data.get('panel_port')} 已被占用：{data.get('port_holder') or '未知进程'}"
                if not port_free and not existing
                else "端口可用"
            ),
        )
    )
    checks.append(
        PreflightCheck(
            key="existing",
            label=f"已有 {panel_label} 安装",
            ok=not existing,
            fatal=False,
            detail=(
                f"检测到已安装（{existing_version}），请使用“接管已有面板”"
                if existing
                else "未检测到已有安装"
            ),
        )
    )

    if domain:
        resolved = data.get("resolved_ip") or ""
        public_ip = data.get("public_ip") or ""
        ok = bool(resolved) and (not public_ip or resolved == public_ip)
        detail = f"{domain} → {resolved or '未解析'}"
        if public_ip:
            detail += f"（服务器出口 IP {public_ip}）"
        checks.append(
            PreflightCheck(key="dns", label="域名解析", ok=ok, detail=detail)
        )
        checks.append(
            PreflightCheck(
                key="ntp",
                label="系统时间同步",
                ok=data.get("ntp_synced") != "no",
                fatal=False,
                detail=f"NTPSynchronized={data.get('ntp_synced')}",
            )
        )
    return checks


# --------------------------------------------------------------------------
# 面板接管与登录测试
# --------------------------------------------------------------------------


def _panel_client(session: SshSession, panel: VpsPanel) -> XuiPanelClient | SuiPanelClient:
    if not panel.password:
        raise PanelUnavailableError("面板密码未配置")
    if panel.kind == PANEL_KIND_SUI:
        return SuiPanelClient(
            session,
            port=panel.port,
            base_path=panel.web_base_path,
            scheme=panel.scheme,
            username=panel.username,
            password=panel.password,
            host_header=panel.domain,
        )
    return XuiPanelClient(
        session,
        port=panel.port,
        base_path=panel.web_base_path,
        scheme=panel.scheme,
        username=panel.username,
        password=panel.password,
        host_header=panel.domain,
    )


def list_panels(db: Session, server_id: int | None = None) -> list[VpsPanel]:
    statement = select(VpsPanel).order_by(VpsPanel.id)
    if server_id is not None:
        statement = statement.where(VpsPanel.server_id == server_id)
    return list(db.scalars(statement).all())


def get_panel(db: Session, panel_id: int) -> VpsPanel:
    panel = db.get(VpsPanel, panel_id)
    if panel is None:
        raise NotFoundError("面板不存在")
    return panel


def adopt_panel(db: Session, server: VpsServer, payload: PanelAdoptRequest) -> VpsPanel:
    existing = db.scalar(
        select(VpsPanel).where(
            VpsPanel.server_id == server.id,
            VpsPanel.port == payload.port,
        )
    )
    if existing is not None:
        raise ConflictError("该端口的面板已登记")

    session = open_server_session(server)
    try:
        if payload.kind == PANEL_KIND_SUI:
            client: XuiPanelClient | SuiPanelClient = SuiPanelClient(
                session,
                port=payload.port,
                base_path=payload.web_base_path,
                scheme=payload.scheme,
                username=payload.username,
                password=payload.password,
                host_header=payload.domain,
            )
        else:
            client = XuiPanelClient(
                session,
                port=payload.port,
                base_path=payload.web_base_path,
                scheme=payload.scheme,
                username=payload.username,
                password=payload.password,
                host_header=payload.domain,
            )
        try:
            client.login()
            inbounds = client.list_inbounds()
        finally:
            client.close()
        observed_fingerprint = session.host_key_fingerprint
        observed_algorithm = session.host_key_algorithm
    finally:
        session.close()

    panel = VpsPanel(
        server_id=server.id,
        kind=payload.kind,
        scheme=payload.scheme,
        port=payload.port,
        web_base_path=payload.web_base_path,
        access_mode=payload.access_mode,
        domain=payload.domain,
        username=payload.username,
        password=payload.password,
        status=VpsPanelStatus.installed.value,
        last_login_at=utcnow(),
        last_login_ok=True,
        last_error=None,
    )
    if not server.host_key_fingerprint:
        server.host_key_fingerprint = observed_fingerprint
        server.host_key_algorithm = observed_algorithm
    db.add(panel)
    db.commit()
    db.refresh(panel)
    logger.info(
        "接管面板：server=%s kind=%s port=%s inbounds=%s",
        server.id,
        payload.kind,
        payload.port,
        len(inbounds),
    )
    return panel


def update_panel(db: Session, panel: VpsPanel, payload: VpsPanelUpdate) -> VpsPanel:
    data = payload.model_dump(exclude_unset=True)
    if "scheme" in data and data["scheme"]:
        panel.scheme = data["scheme"]
    if "domain" in data:
        panel.domain = data["domain"] or None
    if "access_mode" in data and data["access_mode"]:
        panel.access_mode = data["access_mode"]
    panel.last_error = None
    db.commit()
    db.refresh(panel)
    return panel


def delete_panel(db: Session, panel: VpsPanel) -> None:
    node_service.mark_panel_nodes_orphaned(db, panel.id)
    db.delete(panel)
    db.commit()


def panel_login_test(panel: VpsPanel) -> PanelLoginRead:
    session = open_server_session(panel.server)
    try:
        client = _panel_client(session, panel)
        try:
            client.login()
            inbounds = client.list_inbounds()
        finally:
            client.close()
    except PanelApiError as exc:
        panel.last_login_at = utcnow()
        panel.last_login_ok = False
        panel.last_error = exc.message
        raise
    finally:
        session.close()

    panel.last_login_at = utcnow()
    panel.last_login_ok = True
    panel.last_error = None
    panel.status = VpsPanelStatus.installed.value
    return PanelLoginRead(ok=True, detail=f"登录成功，读取到 {len(inbounds)} 个入站")


def _require_panel(panel: VpsPanel) -> None:
    if panel.status != VpsPanelStatus.installed.value:
        raise PanelUnavailableError("面板尚未安装完成")


def _require_xui_panel(panel: VpsPanel) -> None:
    """仅允许 3x-ui 的入站操作；S-UI 一键生成走独立的 sing-box 适配器。"""

    _require_panel(panel)
    if panel.kind != PANEL_KIND_XUI:
        raise ValidationError("当前功能仅支持 3x-ui 面板")


def list_inbounds(panel: VpsPanel) -> list[dict[str, Any]]:
    _require_panel(panel)
    session = open_server_session(panel.server)
    try:
        client = _panel_client(session, panel)
        try:
            client.login()
            return [item.to_read() for item in client.list_inbounds()]
        finally:
            client.close()
    finally:
        session.close()


def _sui_inbound_node_links(
    inbound: Any, raw_links: list[SuiClientLink]
) -> list[InboundNodeLink]:
    """把 S-UI 已生成的分享链接转换为节点导入结构。"""

    base = (getattr(inbound, "remark", "") or "").strip()
    links: list[InboundNodeLink] = []
    for item in raw_links:
        uri = (item.uri or "").strip()
        if not uri:
            continue
        name = (item.client_remark or item.client_name or "").strip()
        if not name:
            name = f"{base} #{item.client_id}" if base else f"client-{item.client_id}"
        elif base and name.lower() != base.lower():
            name = f"{base} · {name}"
        links.append(
            InboundNodeLink(
                name=name[:128],
                link=uri,
                enabled=item.enabled,
                client_email=item.client_name or None,
            )
        )
    return links


def import_inbound_nodes(db: Session, panel: VpsPanel, inbound_id: int) -> dict[str, Any]:
    """同步一个入站的客户端；同一面板客户端重复导入时更新原节点。"""

    _require_panel(panel)
    action = "inbound_import_nodes"
    params: dict[str, Any] = {"inbound_id": inbound_id}
    started_at = utcnow()
    session = None
    try:
        session = open_server_session(panel.server)
        client = _panel_client(session, panel)
        try:
            client.login()
            current = client.get_inbound(inbound_id)
            if current is None:
                raise NotFoundError("入站不存在")
            params.update(
                {
                    "remark": current.remark,
                    "protocol": current.protocol,
                    "port": current.port,
                }
            )
            try:
                if panel.kind == PANEL_KIND_SUI:
                    links = _sui_inbound_node_links(
                        current,
                        client.list_inbound_links(inbound_id),  # type: ignore[union-attr]
                    )
                else:
                    links = build_inbound_node_links(current, panel_node_host(panel))
            except InboundNodeImportError as exc:
                if str(exc) != EMPTY_INBOUND_MESSAGE:
                    raise
                links = []
        finally:
            client.close()

        outcome = node_service.import_panel_nodes(
            db,
            panel_id=panel.id,
            inbound_id=inbound_id,
            links=links,
        )
        missing = node_service.mark_panel_nodes_missing(
            db,
            panel.id,
            set(outcome.node_ids),
            inbound_id=inbound_id,
        )

        result = {
            "inbound_id": inbound_id,
            "total": outcome.total,
            "added": outcome.added,
            "updated": outcome.updated,
            "duplicate": outcome.duplicate,
            "missing": missing,
            "failed": outcome.failed,
            "errors": outcome.errors,
        }
        _record_inbound_operation(db, panel, action, params, started_at, result=result)
        return result
    except InboundNodeImportError as exc:
        error = ValidationError(str(exc))
        _audit_inbound_failure(db, panel, action, params, started_at, error)
        raise error from exc
    except Exception as exc:
        _audit_inbound_failure(db, panel, action, params, started_at, exc)
        raise
    finally:
        if session is not None:
            session.close()


def sync_panel_nodes(db: Session, panel: VpsPanel) -> dict[str, Any]:
    """重新同步整个面板的所有可导入入站，并标记已消失的客户端。"""

    _require_panel(panel)
    action = "panel_nodes_sync"
    started_at = utcnow()
    params: dict[str, Any] = {}
    session = None
    keep_node_ids: set[int] = set()
    exempt_inbound_ids: set[int] = set()
    totals = {"total": 0, "added": 0, "updated": 0, "duplicate": 0, "failed": 0}
    errors: list[str] = []
    try:
        session = open_server_session(panel.server)
        client = _panel_client(session, panel)
        try:
            client.login()
            inbounds = client.list_inbounds()
            host = "" if panel.kind == PANEL_KIND_SUI else panel_node_host(panel)
            importable_protocols = (
                {
                    "vless",
                    "vmess",
                    "trojan",
                    "shadowsocks",
                    "hysteria",
                    "hysteria2",
                    "tuic",
                    "anytls",
                }
                if panel.kind == PANEL_KIND_SUI
                else {"vless", "vmess", "trojan", "shadowsocks", "hysteria"}
            )
            for inbound in inbounds:
                if inbound.protocol.lower() not in importable_protocols:
                    exempt_inbound_ids.add(inbound.id)
                    continue
                try:
                    if panel.kind == PANEL_KIND_SUI:
                        links = _sui_inbound_node_links(
                            inbound,
                            client.list_inbound_links(inbound.id),  # type: ignore[union-attr]
                        )
                    else:
                        links = build_inbound_node_links(inbound, host)
                except InboundNodeImportError as exc:
                    if str(exc) == EMPTY_INBOUND_MESSAGE:
                        links = []
                    else:
                        exempt_inbound_ids.add(inbound.id)
                        errors.append(f"{inbound.remark or inbound.id}: {exc}")
                        continue
                except Exception as exc:  # noqa: BLE001 - 单个入站失败不影响其余入站
                    exempt_inbound_ids.add(inbound.id)
                    errors.append(f"{inbound.remark or inbound.id}: {exc}")
                    continue
                outcome = node_service.import_panel_nodes(
                    db,
                    panel_id=panel.id,
                    inbound_id=inbound.id,
                    links=links,
                )
                totals["total"] += outcome.total
                totals["added"] += outcome.added
                totals["updated"] += outcome.updated
                totals["duplicate"] += outcome.duplicate
                totals["failed"] += outcome.failed
                errors.extend(outcome.errors)
                keep_node_ids.update(outcome.node_ids)
        finally:
            client.close()

        missing = node_service.mark_panel_nodes_missing(
            db,
            panel.id,
            keep_node_ids,
            exempt_inbound_ids=exempt_inbound_ids,
        )
        result = {
            "panel_id": panel.id,
            "inbounds": len(inbounds),
            **totals,
            "missing": missing,
            "errors": errors,
        }
        _record_inbound_operation(db, panel, action, params, started_at, result=result)
        return result
    except Exception as exc:
        _audit_inbound_failure(db, panel, action, params, started_at, exc)
        raise
    finally:
        if session is not None:
            session.close()


def cleanup_panel_nodes(db: Session, panel: VpsPanel) -> dict[str, Any]:
    """删除已标记为 missing 的面板节点；普通节点不受影响。"""

    action = "panel_nodes_cleanup"
    started_at = utcnow()
    try:
        deleted = node_service.delete_missing_panel_nodes(db, panel.id)
        result = {"panel_id": panel.id, "deleted": deleted}
        _record_inbound_operation(db, panel, action, {}, started_at, result=result)
        return result
    except Exception as exc:
        _audit_inbound_failure(db, panel, action, {}, started_at, exc)
        raise


def _record_inbound_operation(
    db: Session,
    panel: VpsPanel,
    action: str,
    params: dict[str, Any],
    started_at: datetime,
    *,
    result: dict[str, Any] | None = None,
    error: str | None = None,
) -> None:
    """记录节点增删改/启停审计；params 只保留可安全回显的字段。"""

    finished_at = utcnow()
    operation = VpsOperation(
        server_id=panel.server_id,
        panel_id=panel.id,
        action=action,
        status=(
            VpsOperationStatus.failed.value
            if error
            else VpsOperationStatus.succeeded.value
        ),
        params=params,
        steps=[],
        result=result or {},
        error=error,
        started_at=started_at,
        finished_at=finished_at,
        duration_ms=max(0, int((finished_at - started_at).total_seconds() * 1000)),
    )
    db.add(operation)
    db.commit()


def _audit_inbound_failure(
    db: Session,
    panel: VpsPanel,
    action: str,
    params: dict[str, Any],
    started_at: datetime,
    exc: Exception,
) -> None:
    message = getattr(exc, "message", str(exc))[:500]
    try:
        _record_inbound_operation(
            db, panel, action, params, started_at, error=message or "未知错误"
        )
    except Exception:  # noqa: BLE001 - 审计写入失败不应覆盖原始远端错误
        logger.exception("写入入站操作审计失败：action=%s panel=%s", action, panel.id)


def create_inbound(db: Session, panel: VpsPanel, payload: InboundCreate) -> dict[str, Any]:
    _require_xui_panel(panel)
    action = "inbound_create"
    params = {
        "remark": payload.remark,
        "protocol": payload.protocol,
        "port": payload.port,
        "enable": payload.enable,
    }
    started_at = utcnow()
    body = build_inbound_payload(
        protocol=payload.protocol,
        port=payload.port,
        remark=payload.remark,
        listen=payload.listen,
        settings=payload.settings,
        stream_settings=payload.stream_settings,
        sniffing=payload.sniffing,
        enable=payload.enable,
    )
    session = None
    try:
        session = open_server_session(panel.server)
        client = _panel_client(session, panel)
        try:
            client.login()
            client.add_inbound(body)
        finally:
            client.close()
        result = {"ok": True, "remark": payload.remark, "port": payload.port}
        _record_inbound_operation(db, panel, action, params, started_at, result=result)
        return {"ok": True}
    except Exception as exc:
        _audit_inbound_failure(db, panel, action, params, started_at, exc)
        raise
    finally:
        if session is not None:
            session.close()


def node_generator_options(db: Session, panel: VpsPanel) -> dict[str, Any]:
    _require_panel(panel)
    config = deepseek_service.get_config(db, get_settings())
    if panel.kind == PANEL_KIND_SUI:
        return sui_nodes.generator_options(config)
    return node_generator.generator_options(config)


def _collect_used_ports(session: SshSession, inbounds: list[Any]) -> set[int]:
    used = {item.port for item in inbounds if item.port}
    result = session.run("ss -H -lntu 2>/dev/null | awk '{print $5}'", timeout=30)
    for line in result.stdout.splitlines():
        token = line.strip()
        if not token:
            continue
        port_text = token.rsplit(":", 1)[-1]
        if port_text.isdigit():
            port = int(port_text)
            if 1 <= port <= 65535:
                used.add(port)
    return used


def _resolve_sui_tls(
    client: SuiPanelClient,
    plan: sui_nodes.GeneratedSuiNode,
    *,
    managed_certificate: Any,
) -> tuple[int, sui_nodes.GeneratedSuiNode, int | None]:
    """为 S-UI 节点选择或创建 TLS 记录；返回 tls_id、最终计划和新记录 id。"""

    if plan.tls_mode == "none":
        return 0, plan, None

    entries = client.list_tls()
    existing = sui_nodes.find_reusable_tls(
        entries,
        mode=plan.tls_mode,
        sni=plan.sni,
        alpn=sui_nodes.alpn_for(plan),
        reality_port=plan.reality_port,
    )
    if existing is not None:
        tls_id = int(getattr(existing, "id", 0) or 0)
        domain = sui_nodes.tls_entry_domain(existing)
        if plan.tls_mode == "tls" and domain:
            plan = sui_nodes.with_tls_domain(plan, domain)
        _require_cdn_domain(plan)
        return tls_id, plan, None

    if plan.tls_mode == "reality":
        if not plan.sni:
            raise ValidationError("Reality 模板缺少伪装域名")
        payload = sui_nodes.build_reality_tls_payload(
            sni=plan.sni, server_port=plan.reality_port
        )
        expected_name = str(payload["name"])
    else:
        if managed_certificate is None:
            raise ValidationError(
                "S-UI 中没有可复用的 TLS 配置，且服务器没有可用的共享证书；"
                "请先在 S-UI 创建 TLS，或在 ProxyHub 为服务器上传证书。"
            )
        domain = managed_certificate.domain.strip().lower().rstrip(".")
        plan = sui_nodes.with_tls_domain(plan, domain)
        payload = sui_nodes.build_managed_tls_payload(
            domain=domain,
            cert_path=managed_certificate.cert_path,
            key_path=managed_certificate.key_path,
            alpn=sui_nodes.alpn_for(plan),
        )
        expected_name = str(payload["name"])

    before_ids = {item.id for item in entries}
    client.create_tls(payload)
    after = client.list_tls()
    created = next(
        (
            item
            for item in after
            if item.id not in before_ids and item.name == expected_name
        ),
        None,
    )
    if created is None:
        created = next((item for item in after if item.id not in before_ids), None)
    if created is None:
        raise PanelApiError("S-UI 已保存 TLS 配置，但刷新列表后未能定位新记录")

    domain = sui_nodes.tls_entry_domain(created)
    if plan.tls_mode == "tls" and domain:
        plan = sui_nodes.with_tls_domain(plan, domain)
    _require_cdn_domain(plan)
    return created.id, plan, created.id


def _require_cdn_domain(plan: sui_nodes.GeneratedSuiNode) -> None:
    """CDN 节点的客户端地址必须是域名，否则流量不会经过 Cloudflare。"""

    if plan.cdn and not plan.sni:
        raise ValidationError(
            "Cloudflare CDN 模板需要域名作为客户端地址；请先为该服务器配置带域名的 TLS 证书，"
            "或在 ProxyHub 登记对应域名的共享证书。"
        )


def _normalize_cert_domain(value: str | None) -> str:
    return (value or "").strip().lower().rstrip(".")


def _upsert_external_certificate(
    db: Session,
    *,
    server_id: int,
    scanned: ScannedCertificate,
    panel_id: int | None,
    purpose: str,
) -> VpsCertificate:
    rows = list(
        db.scalars(
            select(VpsCertificate).where(VpsCertificate.server_id == server_id)
        ).all()
    )
    record = next(
        (
            item
            for item in rows
            if item.cert_path == scanned.cert_path and item.key_path == scanned.key_path
        ),
        None,
    )
    if record is None:
        record = next(
            (
                item
                for item in rows
                if item.provider == "external"
                and _normalize_cert_domain(item.domain)
                == _normalize_cert_domain(scanned.domain)
            ),
            None,
        )
    if record is None:
        record = VpsCertificate(
            server_id=server_id,
            panel_id=panel_id,
            domain=scanned.domain,
            purpose=purpose,
            mode="external",
            provider="external",
            cert_path=scanned.cert_path,
            key_path=scanned.key_path,
            issuer=scanned.issuer,
            not_before=scanned.not_before,
            not_after=scanned.not_after,
            fingerprint=scanned.fingerprint,
            status=certificate_status_for(scanned.not_after),
            auto_renew=False,
            last_checked_at=utcnow(),
        )
        db.add(record)
    else:
        record.domain = scanned.domain
        record.cert_path = scanned.cert_path
        record.key_path = scanned.key_path
        record.issuer = scanned.issuer
        record.not_before = scanned.not_before
        record.not_after = scanned.not_after
        record.fingerprint = scanned.fingerprint
        record.status = certificate_status_for(scanned.not_after)
        record.last_checked_at = utcnow()
        record.last_error = None
    return record


def _pick_discovered_certificate(
    discovered: list[ScannedCertificate],
    *,
    domain: str | None,
    sni: str | None = None,
) -> ScannedCertificate:
    wanted = {_normalize_cert_domain(domain), _normalize_cert_domain(sni)} - {""}
    for item in discovered:
        if _normalize_cert_domain(item.domain) in wanted:
            return item
    if len(discovered) == 1:
        return discovered[0]
    domains = "、".join(sorted({item.domain for item in discovered}))
    raise ValidationError(
        f"服务器上发现多张证书（{domains}），无法确定使用哪一张；"
        "请填写面板域名，或在生成节点时指定 SNI。"
    )


def _discover_shared_certificate(
    db: Session,
    session: SshSession,
    panel: VpsPanel,
    *,
    sni: str | None = None,
) -> VpsCertificate | None:
    """服务器上已有证书但数据库未登记时，自动发现并登记为外部证书。"""

    try:
        discovered = discover_certificates(session)
    except Exception as exc:  # noqa: BLE001 - 扫描失败不应阻断 Reality / SS
        logger.info("生成 S-UI 节点时扫描服务器证书失败：%s", type(exc).__name__)
        return None
    if not discovered:
        return None
    try:
        scanned = _pick_discovered_certificate(discovered, domain=panel.domain, sni=sni)
    except ValidationError as exc:
        logger.info("发现多张证书但无法自动选择：%s", exc)
        return None
    record = _upsert_external_certificate(
        db,
        server_id=panel.server_id,
        scanned=scanned,
        panel_id=panel.id,
        purpose="shared",
    )
    db.commit()
    db.refresh(record)
    logger.info(
        "自动发现服务器证书：server=%s domain=%s cert=%s",
        panel.server_id,
        record.domain,
        record.cert_path,
    )
    return record


def _generate_sui_inbound_node(
    db: Session, panel: VpsPanel, payload: InboundGenerateRequest
) -> dict[str, Any]:
    action = "inbound_generate"
    params: dict[str, Any] = {
        "preset": payload.preset,
        "source": "local",
        "import_to_nodes": payload.import_to_nodes,
    }
    if payload.prompt:
        params["prompt_provided"] = True
        params["prompt_length"] = len(payload.prompt)
    started_at = utcnow()
    session = None
    client: SuiPanelClient | None = None
    created_client_id: int | None = None
    created_tls_id: int | None = None
    inbound_created = False
    try:
        session = open_server_session(panel.server)
        client = _panel_client(session, panel)
        if not isinstance(client, SuiPanelClient):
            raise PanelUnavailableError("面板类型不是 S-UI")
        client.login()
        before = client.list_inbounds()
        before_ids = {item.id for item in before}

        managed_certificate = None
        from app.services.vps import camouflage

        reality_profile = camouflage.active_reality_profile(db, panel.server_id)
        reality_default_sni = reality_profile[0] if reality_profile else None
        try:
            from app.services.vps import certificate_manager

            managed_certificate = certificate_manager.resolve_shared_certificate(db, panel)
        except Exception as exc:  # noqa: BLE001 - 无证书时仍允许 Reality / SS
            logger.info("生成 S-UI 节点时未读取到共享证书：%s", type(exc).__name__)
        if managed_certificate is None:
            managed_certificate = _discover_shared_certificate(
                db, session, panel, sni=payload.sni or reality_default_sni
            )

        tls_entries = client.list_tls()
        tls_available = bool(
            sui_nodes.find_reusable_tls(tls_entries, mode="tls") or managed_certificate
        )
        deepseek_config = deepseek_service.get_config(db, get_settings())
        plan = sui_nodes.plan_node(
            deepseek=deepseek_config,
            preset=payload.preset,
            prompt=payload.prompt,
            remark=payload.remark,
            port=payload.port,
            sni=payload.sni,
            used_ports=_collect_used_ports(session, before),
            used_remarks={item.remark for item in before if item.remark},
            tls_available=tls_available,
            reality_default_sni=reality_default_sni,
            reality_target_port=reality_profile[1] if reality_profile else 443,
        )

        tls_id, plan, created_tls_id = _resolve_sui_tls(
            client,
            plan,
            managed_certificate=managed_certificate,
        )
        params.update(
            {
                "preset": plan.preset,
                "protocol": plan.protocol,
                "port": plan.port,
                "remark": plan.remark,
                "source": plan.source,
                "tls_id": tls_id,
            }
        )

        before_clients = {item.id for item in client.list_clients()}
        client.create_client(sui_nodes.build_client_payload(plan))
        created_client = next(
            (
                item
                for item in client.list_clients()
                if item.id not in before_clients and item.name == plan.client_name
            ),
            None,
        )
        if created_client is None:
            raise PanelApiError("S-UI 已保存客户端，但刷新列表后未能定位新记录")
        created_client_id = created_client.id

        inbound_payload = sui_nodes.build_inbound_payload(
            plan,
            tls_id=tls_id,
            server_host=panel_node_host(panel),
        )
        client.create_inbound(inbound_payload, client_ids=[created_client_id])
        inbound_created = True

        after = client.list_inbounds()
        created = next((item for item in after if item.id not in before_ids), None)
        if created is None:
            created = next(
                (
                    item
                    for item in after
                    if item.port == plan.port and item.remark == plan.remark
                ),
                None,
            )
        if created is None:
            raise PanelApiError("S-UI 已保存入站，但刷新列表后未能定位新记录")

        raw_links = client.list_inbound_links(created.id)
        node_links = _sui_inbound_node_links(created, raw_links)
        links = [item.link for item in node_links]
        notes = list(plan.notes)
        if not node_links:
            notes.append("入站已创建，但 S-UI 暂未生成分享链接，请稍后在面板中刷新。")

        import_result: dict[str, Any] | None = None
        if payload.import_to_nodes and node_links:
            try:
                outcome = node_service.import_panel_nodes(
                    db,
                    panel_id=panel.id,
                    inbound_id=created.id,
                    links=node_links,
                )
                import_result = {
                    "inbound_id": created.id,
                    "total": outcome.total,
                    "added": outcome.added,
                    "updated": outcome.updated,
                    "duplicate": outcome.duplicate,
                    "missing": 0,
                    "failed": outcome.failed,
                    "errors": outcome.errors,
                }
            except Exception as exc:  # noqa: BLE001 - 入站已创建，导入失败需单独提示
                logger.warning("生成 S-UI 节点后导入节点管理失败：%s", type(exc).__name__)
                import_result = {
                    "inbound_id": created.id,
                    "total": len(links),
                    "added": 0,
                    "updated": 0,
                    "duplicate": 0,
                    "missing": 0,
                    "failed": len(links),
                    "errors": ["节点已创建，但导入节点管理失败，请使用导入按钮重试"],
                }

        result = {
            "ok": True,
            "inbound_id": created.id,
            "preset": plan.preset,
            "protocol": plan.protocol,
            "port": plan.port,
            "source": plan.source,
            "imported": import_result or {},
        }
        _record_inbound_operation(db, panel, action, params, started_at, result=result)
        return {
            "inbound_id": created.id,
            "preset": plan.preset,
            "protocol": plan.protocol,
            "port": plan.port,
            "remark": plan.remark,
            "source": plan.source,
            "share_links": links,
            "import_result": import_result,
            "notes": notes,
        }
    except Exception as exc:
        if client is not None and inbound_created is False:
            if created_client_id is not None:
                try:
                    client.delete_client(created_client_id)
                except Exception:  # noqa: BLE001 - 清理失败不覆盖原始错误
                    logger.warning("回滚 S-UI 客户端失败：client_id=%s", created_client_id)
            if created_tls_id is not None:
                try:
                    client.delete_tls(created_tls_id)
                except Exception:  # noqa: BLE001 - 清理失败不覆盖原始错误
                    logger.warning("回滚 S-UI TLS 失败：tls_id=%s", created_tls_id)
        _audit_inbound_failure(db, panel, action, params, started_at, exc)
        raise
    finally:
        if client is not None:
            client.close()
        if session is not None:
            session.close()


def generate_inbound_node(
    db: Session, panel: VpsPanel, payload: InboundGenerateRequest
) -> dict[str, Any]:
    """一键生成入站，并按请求导入节点管理。AI 只参与模板规划，不接触凭据。"""

    _require_panel(panel)
    if panel.kind == PANEL_KIND_SUI:
        return _generate_sui_inbound_node(db, panel, payload)
    _require_xui_panel(panel)
    action = "inbound_generate"
    params: dict[str, Any] = {
        "preset": payload.preset,
        "source": "local",
        "import_to_nodes": payload.import_to_nodes,
    }
    if payload.prompt:
        # 自然语言里可能误粘贴凭据或订阅地址；审计只记录是否使用及长度。
        params["prompt_provided"] = True
        params["prompt_length"] = len(payload.prompt)
    started_at = utcnow()
    session = None
    client = None
    try:
        session = open_server_session(panel.server)
        client = _panel_client(session, panel)
        client.login()
        before = client.list_inbounds()
        before_ids = {item.id for item in before}

        certificate = None
        from app.services.vps import camouflage

        reality_profile = camouflage.active_reality_profile(db, panel.server_id)
        reality_default_sni = reality_profile[0] if reality_profile else None
        try:
            from app.services.vps import certificate_manager

            managed = certificate_manager.resolve_shared_certificate(db, panel)
            if managed is not None:
                certificate = node_generator.CertificateContext(
                    cert_path=managed.cert_path,
                    key_path=managed.key_path,
                    domain=managed.domain,
                )
            else:
                scanned = scan_xui_certificate(session)
                certificate = node_generator.CertificateContext(
                    cert_path=scanned.cert_path,
                    key_path=scanned.key_path,
                    domain=scanned.domain,
                )
        except Exception as exc:  # noqa: BLE001 - 无证书时仍允许 Reality / SS
            logger.info("生成节点时未读取到面板证书：%s", type(exc).__name__)

        context = node_generator.GeneratorContext(
            used_ports=_collect_used_ports(session, before),
            used_remarks={item.remark for item in before if item.remark},
            certificate=certificate,
            reality_default_sni=reality_default_sni,
            reality_target=(
                f"127.0.0.1:{reality_profile[1]}" if reality_profile else None
            ),
        )
        deepseek_config = deepseek_service.get_config(db, get_settings())
        plan = node_generator.plan_inbound(
            deepseek=deepseek_config,
            preset=payload.preset,
            prompt=payload.prompt,
            remark=payload.remark,
            port=payload.port,
            sni=payload.sni,
            context=context,
        )
        params.update(
            {
                "preset": plan.preset,
                "protocol": plan.protocol,
                "port": plan.port,
                "remark": plan.remark,
                "source": plan.source,
            }
        )
        body = build_inbound_payload(
            protocol=plan.protocol,
            port=plan.port,
            remark=plan.remark,
            settings=plan.settings,
            stream_settings=plan.stream_settings,
            sniffing=plan.sniffing,
            enable=True,
        )
        client.add_inbound(body)

        after = client.list_inbounds()
        created = next((item for item in after if item.id not in before_ids), None)
        if created is None:
            created = next(
                (
                    item
                    for item in after
                    if item.port == plan.port and item.remark == plan.remark
                ),
                None,
            )

        links: list[str] = []
        node_links: list[Any] = []
        import_result: dict[str, Any] | None = None
        notes = list(plan.notes)
        if created is not None:
            try:
                node_links = build_inbound_node_links(created, panel_node_host(panel))
                links = [item.link for item in node_links]
            except InboundNodeImportError as exc:
                notes.append(str(exc))
            if payload.import_to_nodes and node_links:
                try:
                    outcome = node_service.import_panel_nodes(
                        db,
                        panel_id=panel.id,
                        inbound_id=created.id,
                        links=node_links,
                    )
                    import_result = {
                        "inbound_id": created.id,
                        "total": outcome.total,
                        "added": outcome.added,
                        "updated": outcome.updated,
                        "duplicate": outcome.duplicate,
                        "missing": 0,
                        "failed": outcome.failed,
                        "errors": outcome.errors,
                    }
                except Exception as exc:  # noqa: BLE001 - 入站已创建，导入失败需单独提示
                    logger.warning("生成节点后导入节点管理失败：%s", type(exc).__name__)
                    import_result = {
                        "inbound_id": created.id,
                        "total": len(links),
                        "added": 0,
                        "updated": 0,
                        "duplicate": 0,
                        "missing": 0,
                        "failed": len(links),
                        "errors": ["节点已创建，但导入节点管理失败，请使用导入按钮重试"],
                    }
        else:
            notes.append("节点已创建，但刷新入站列表后未能定位到新记录，请手动刷新。")

        inbound_id = created.id if created is not None else 0
        result = {
            "ok": True,
            "inbound_id": inbound_id,
            "preset": plan.preset,
            "protocol": plan.protocol,
            "port": plan.port,
            "source": plan.source,
            "imported": import_result or {},
        }
        _record_inbound_operation(db, panel, action, params, started_at, result=result)
        return {
            "inbound_id": inbound_id,
            "preset": plan.preset,
            "protocol": plan.protocol,
            "port": plan.port,
            "remark": plan.remark,
            "source": plan.source,
            "share_links": links,
            "import_result": import_result,
            "notes": notes,
        }
    except Exception as exc:
        _audit_inbound_failure(db, panel, action, params, started_at, exc)
        raise
    finally:
        if client is not None:
            client.close()
        if session is not None:
            session.close()


def update_inbound(
    db: Session, panel: VpsPanel, inbound_id: int, payload: InboundUpdate
) -> dict[str, Any]:
    _require_xui_panel(panel)
    action = "inbound_update"
    params: dict[str, Any] = {"inbound_id": inbound_id}
    started_at = utcnow()
    session = None
    try:
        session = open_server_session(panel.server)
        client = _panel_client(session, panel)
        try:
            client.login()
            current = client.get_inbound(inbound_id)
            if current is None:
                raise NotFoundError("入站不存在")
            raw = current.raw
            body = build_inbound_payload(
                protocol=payload.protocol or current.protocol,
                port=payload.port or current.port,
                remark=payload.remark or current.remark,
                listen=payload.listen if payload.listen is not None else current.listen,
                settings=payload.settings if payload.settings is not None else current.settings,
                stream_settings=(
                    payload.stream_settings
                    if payload.stream_settings is not None
                    else current.stream_settings
                ),
                sniffing=payload.sniffing if payload.sniffing is not None else current.sniffing,
                enable=payload.enable if payload.enable is not None else current.enabled,
                inbound_id=inbound_id,
            )
            # update 接口会覆盖统计字段；保留原有累计值，避免改备注/端口时清零。
            for key in ("expiryTime", "tag", "total", "up", "down", "allocate"):
                if raw.get(key) not in (None, ""):
                    body[key] = raw[key]
            client.update_inbound(inbound_id, body)
            params.update(
                {
                    "remark": body["remark"],
                    "protocol": body["protocol"],
                    "port": body["port"],
                }
            )
        finally:
            client.close()
        result = {"ok": True, "inbound_id": inbound_id}
        _record_inbound_operation(db, panel, action, params, started_at, result=result)
        return {"ok": True}
    except Exception as exc:
        _audit_inbound_failure(db, panel, action, params, started_at, exc)
        raise
    finally:
        if session is not None:
            session.close()


def delete_inbound(
    db: Session, panel: VpsPanel, inbound_id: int, confirm_remark: str
) -> dict[str, Any]:
    _require_panel(panel)
    action = "inbound_delete"
    params: dict[str, Any] = {"inbound_id": inbound_id, "confirm_remark": confirm_remark}
    started_at = utcnow()
    session = None
    try:
        session = open_server_session(panel.server)
        client = _panel_client(session, panel)
        try:
            client.login()
            current = client.get_inbound(inbound_id)
            if current is None:
                raise NotFoundError("入站不存在")
            if current.remark != confirm_remark:
                raise ValidationError("确认名称与节点备注不一致，已取消删除")
            params.update(
                {
                    "remark": current.remark,
                    "protocol": current.protocol,
                    "port": current.port,
                }
            )
            if isinstance(client, SuiPanelClient):
                # S-UI 的删除接口按 tag（即备注）定位入站，同时会清理关联客户端。
                client.delete_inbound(current.remark)
            else:
                client.delete_inbound(inbound_id)
        finally:
            client.close()
        missing = node_service.mark_panel_nodes_missing(
            db, panel.id, set(), inbound_id=inbound_id
        )
        result = {"ok": True, "remark": current.remark, "nodes_missing": missing}
        _record_inbound_operation(db, panel, action, params, started_at, result=result)
        return result
    except Exception as exc:
        _audit_inbound_failure(db, panel, action, params, started_at, exc)
        raise
    finally:
        if session is not None:
            session.close()


def toggle_inbound(
    db: Session, panel: VpsPanel, inbound_id: int, enable: bool
) -> dict[str, Any]:
    _require_xui_panel(panel)
    action = "inbound_enable" if enable else "inbound_disable"
    params: dict[str, Any] = {"inbound_id": inbound_id, "enable": enable}
    started_at = utcnow()
    session = None
    try:
        session = open_server_session(panel.server)
        client = _panel_client(session, panel)
        try:
            client.login()
            client.set_enable(inbound_id, enable)
        finally:
            client.close()
        result = {"ok": True, "enable": enable}
        _record_inbound_operation(db, panel, action, params, started_at, result=result)
        return result
    except Exception as exc:
        _audit_inbound_failure(db, panel, action, params, started_at, exc)
        raise
    finally:
        if session is not None:
            session.close()


# --------------------------------------------------------------------------
# 证书
# --------------------------------------------------------------------------


def list_certificates(db: Session, server_id: int | None = None) -> list[VpsCertificate]:
    statement = select(VpsCertificate).order_by(VpsCertificate.not_after)
    if server_id is not None:
        statement = statement.where(VpsCertificate.server_id == server_id)
    return list(db.scalars(statement).all())


def get_certificate(db: Session, certificate_id: int) -> VpsCertificate:
    cert = db.get(VpsCertificate, certificate_id)
    if cert is None:
        raise NotFoundError("证书不存在")
    return cert


def scan_panel_certificate(db: Session, panel: VpsPanel) -> VpsCertificate:
    """扫描面板当前证书，并登记或刷新对应的证书记录。

    已有证书视为外部证书：只记录路径、有效期、签发者和指纹，不启用
    ProxyHub 的续期定时器，也不覆盖原有证书文件。
    """

    _require_panel(panel)
    session = open_server_session(panel.server)
    try:
        if panel.kind == PANEL_KIND_SUI:
            discovered = discover_certificates(session)
            if not discovered:
                raise ValidationError(
                    "服务器上没有找到可用的证书；请先在 S-UI 添加 TLS，"
                    "或为服务器上传证书。"
                )
            scanned = _pick_discovered_certificate(discovered, domain=panel.domain)
            purpose = "shared"
        else:
            scanned = scan_xui_certificate(session)
            purpose = "panel"
    finally:
        session.close()

    record = _upsert_external_certificate(
        db,
        server_id=panel.server_id,
        scanned=scanned,
        panel_id=panel.id,
        purpose=purpose,
    )

    db.commit()
    db.refresh(record)
    logger.info(
        "扫描面板证书：server=%s panel=%s domain=%s provider=%s",
        panel.server_id,
        panel.id,
        record.domain,
        record.provider,
    )
    return record


def summary(db: Session) -> dict[str, int]:
    servers_total = int(db.scalar(select(func.count(VpsServer.id))) or 0)
    servers_online = int(
        db.scalar(
            select(func.count(VpsServer.id)).where(VpsServer.status == VpsServerStatus.online.value)
        )
        or 0
    )
    panels_total = int(db.scalar(select(func.count(VpsPanel.id))) or 0)
    certificate_rows = db.execute(
        select(VpsCertificate.status, VpsCertificate.not_after)
    ).all()
    certificates_total = len(certificate_rows)
    certificates_expiring = sum(
        1
        for status, not_after in certificate_rows
        if effective_certificate_status(status, as_utc(not_after))
        in (
            VpsCertificateStatus.expiring.value,
            VpsCertificateStatus.expired.value,
            VpsCertificateStatus.failed.value,
        )
    )
    return {
        "servers_total": servers_total,
        "servers_online": servers_online,
        "panels_total": panels_total,
        "certificates_total": certificates_total,
        "certificates_expiring": certificates_expiring,
    }
