"""3x-ui / S-UI 自动安装与证书续期编排。

整体流程（每一步都写入 ``vps_operations.steps``，前端可轮询）：

    prepare → preflight → (certificate) → panel → verify → persist

约束：
* 面板密码、Cloudflare Token 只在内存与远端 600 参数文件中存在，不写数据库；
* 失败时标记具体步骤，已完成的步骤不会回滚（证书可复用），但安装脚本自身
  在启动失败时会回滚到旧目录；
* 同一台服务器同时只允许一个安装任务。
"""

from __future__ import annotations

import hashlib
import logging
import secrets
import time
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_session_factory
from app.models.mixins import utcnow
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
)
from app.schemas.vps import InstallRequest
from app.services import cloudflare_service
from app.services.errors import ConflictError, NotFoundError, ServiceError, ValidationError
from app.services.vps import certificate_manager, jobs
from app.services.vps.errors import RemoteCommandError
from app.services.vps.scripts import run_script
from app.services.vps.service import (
    build_preflight_checks,
    certificate_status_for,
    open_server_session,
)
from app.services.vps.sui import SuiPanelClient
from app.services.vps.xui import XuiPanelClient

logger = logging.getLogger(__name__)

DEFAULT_XUI_VERSION = "3.11.0"
CERT_BASE_DIR = "/etc/proxyhub/certs"
RELOAD_COMMAND = "systemctl restart x-ui"


def _now_iso() -> str:
    return utcnow().isoformat()


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _mark_sync_failure(db: Session, server_id: int, domain: str, message: str) -> None:
    """记录同步失败，调度器下一轮会据此自动重试。"""

    certificate = db.scalar(
        select(VpsCertificate)
        .where(
            VpsCertificate.server_id == server_id,
            func.lower(VpsCertificate.domain) == domain.strip().lower().rstrip("."),
        )
        .order_by(VpsCertificate.id)
    )
    if certificate is None:
        return
    certificate.last_error = f"同步失败：{message}"[:500]
    certificate.last_checked_at = utcnow()
    db.commit()


def _xui_sha256(settings: Settings, version: str, arch: str) -> str:
    if version != DEFAULT_XUI_VERSION:
        return ""
    mapping = {
        "amd64": settings.vps_xui_sha256_amd64,
        "arm64": settings.vps_xui_sha256_arm64,
        "armv7": settings.vps_xui_sha256_armv7,
    }
    return mapping.get(arch, "")


class StepRecorder:
    """把步骤进度写回 ``vps_operations.steps``（JSON 列需要整体赋值）。"""

    def __init__(self, db: Session, operation: VpsOperation) -> None:
        self.db = db
        self.operation = operation
        self.items: list[dict[str, Any]] = [dict(item) for item in (operation.steps or [])]

    def start(self, key: str, label: str) -> None:
        self.items.append(
            {
                "key": key,
                "label": label,
                "status": "running",
                "detail": None,
                "started_at": _now_iso(),
                "finished_at": None,
            }
        )
        self._flush()

    def finish(self, key: str, detail: str | None = None, status: str = "succeeded") -> None:
        for item in reversed(self.items):
            if item.get("key") == key and item.get("status") == "running":
                item["status"] = status
                item["detail"] = detail
                item["finished_at"] = _now_iso()
                break
        self._flush()

    def _flush(self) -> None:
        self.operation.steps = [dict(item) for item in self.items]
        self.db.commit()


def start_install(db: Session, server: VpsServer, payload: InstallRequest) -> VpsOperation:
    panel_kind = payload.panel_kind
    installed = db.scalar(
        select(VpsPanel).where(
            VpsPanel.server_id == server.id,
            VpsPanel.kind == panel_kind,
            VpsPanel.status == VpsPanelStatus.installed.value,
        )
    )
    if installed is not None:
        raise ConflictError(f"该服务器已登记 {panel_kind} 面板；如需重装请先删除面板记录")

    running = db.scalar(
        select(VpsOperation).where(
            VpsOperation.server_id == server.id,
            VpsOperation.action == "install",
            VpsOperation.status == VpsOperationStatus.running.value,
        )
    )
    if running is not None:
        raise ConflictError("已有安装任务正在执行，请等待完成")

    cf_token: str | None = None
    if payload.issue_certificate:
        connection = cloudflare_service.get_connection(db)
        cf_token = connection.api_token if connection is not None else None
        if not cf_token:
            raise ValidationError(
                "申请证书需要先在「Cloudflare DNS」页面配置 API Token（Zone:Read + DNS:Edit）"
            )

    operation = VpsOperation(
        server_id=server.id,
        action="install",
        status=VpsOperationStatus.running.value,
        params={
            "panel_kind": panel_kind,
            "domain": payload.domain,
            "panel_port": payload.panel_port,
            "access_mode": payload.access_mode,
            "issue_certificate": payload.issue_certificate,
        },
        steps=[],
        result={},
        started_at=utcnow(),
    )
    db.add(operation)
    db.commit()
    db.refresh(operation)

    payload_data = payload.model_dump()
    operation_id = operation.id
    server_id = server.id
    jobs.submit(
        lambda: _run_install(operation_id, server_id, payload_data, cf_token)
    )
    return operation


def _fail(
    db: Session,
    operation: VpsOperation,
    steps: StepRecorder,
    current: str,
    message: str,
    started: float,
) -> None:
    try:
        steps.finish(current, message, "failed")
    except Exception:  # noqa: BLE001 - 记录失败不应掩盖原始错误
        logger.exception("写入失败步骤时出错")
    operation.status = VpsOperationStatus.failed.value
    operation.error = message[:1000]
    operation.finished_at = utcnow()
    operation.duration_ms = int((time.monotonic() - started) * 1000)
    db.commit()


def _run_install(
    operation_id: int,
    server_id: int,
    payload: dict[str, Any],
    cf_token: str | None,
) -> None:
    db = get_session_factory()()
    started = time.monotonic()
    operation = db.get(VpsOperation, operation_id)
    server = db.get(VpsServer, server_id)
    if operation is None or server is None:
        db.close()
        return

    settings = get_settings()
    steps = StepRecorder(db, operation)
    current = "prepare"
    session = None
    try:
        current = "prepare"
        steps.start("prepare", "建立 SSH 连接并校验主机指纹")
        session = open_server_session(server)
        if not server.host_key_fingerprint:
            server.host_key_fingerprint = session.host_key_fingerprint
            server.host_key_algorithm = session.host_key_algorithm
            db.commit()
        steps.finish("prepare", f"指纹 {session.host_key_fingerprint}")

        current = "preflight"
        steps.start("preflight", "检查系统环境")
        domain = payload.get("domain")
        panel_kind = str(payload.get("panel_kind") or PANEL_KIND_XUI)
        is_sui = panel_kind == PANEL_KIND_SUI
        panel_port = int(payload.get("panel_port") or (2095 if is_sui else 2053))
        preflight = run_script(
            session,
            "preflight",
            {
                "DOMAIN": domain or "",
                "PANEL_PORT": str(panel_port),
                "PANEL_KIND": panel_kind,
            },
            timeout=90.0,
        ).data
        checks = build_preflight_checks(preflight, domain, panel_kind=panel_kind)
        fatal = [item for item in checks if item.fatal and not item.ok]
        if fatal:
            raise RemoteCommandError(
                "预检未通过：" + "；".join(f"{item.label}（{item.detail}）" for item in fatal)
            )
        if is_sui:
            if preflight.get("existing_sui") == "1":
                raise ConflictError("服务器已安装 S-UI，请使用「接管已有面板」而不是重新安装")
        elif preflight.get("existing_xui") == "1":
            raise ConflictError("服务器已安装 3x-ui，请使用「接管已有面板」而不是重新安装")
        platform = preflight.get("platform") or ""
        arch = preflight.get("arch") or "amd64"
        steps.finish("preflight", platform)

        certificate: dict[str, str] | None = None
        cert_dir = f"{CERT_BASE_DIR}/{domain}" if domain else ""
        username = payload.get("panel_username") or "admin"
        password = payload.get("panel_password") or ""

        if is_sui:
            current = "panel"
            steps.start("panel", "下载并安装 S-UI")
            web_base_path = "/app"
            listen_ip = "127.0.0.1" if payload.get("access_mode") == "tunnel" else ""
            install = run_script(
                session,
                "install_sui",
                {
                    "SUI_VERSION": settings.vps_sui_version,
                    "PANEL_PORT": str(panel_port),
                    "WEB_BASE_PATH": "/app/",
                    "PANEL_USER": username,
                    "PANEL_PASSWORD": password,
                    "SUB_PORT": str(panel_port + 1),
                    "SUB_PATH": "/sub/",
                    "BACKUP_DIR": "/opt/proxyhub/backups",
                },
                timeout=settings.vps_install_timeout,
            ).data
            steps.finish("panel", f"S-UI {install.get('version') or settings.vps_sui_version}")

            current = "verify"
            steps.start("verify", "验证面板登录与接口")
            panel_scheme = "http"

            def _sui_client() -> SuiPanelClient:
                return SuiPanelClient(
                    session,
                    port=panel_port,
                    base_path=web_base_path,
                    scheme=panel_scheme,
                    username=username,
                    password=password,
                    host_header=domain,
                )

            client = _sui_client()
            try:
                client.login()
                inbounds = client.list_inbounds()
                if listen_ip:
                    client.update_settings({"webListen": listen_ip})
            finally:
                client.close()

            if listen_ip:
                session.run("systemctl restart s-ui", timeout=90.0)
                wait = session.run(
                    "for _ in $(seq 1 30); do "
                    f"ss -lnt 2>/dev/null | grep -q ':{panel_port} ' && exit 0; "
                    "sleep 1; done; exit 1",
                    timeout=60.0,
                )
                if wait.exit_code != 0:
                    raise RemoteCommandError("S-UI 重启后面板端口未恢复监听")
                client = _sui_client()
                try:
                    client.login()
                    inbounds = client.list_inbounds()
                finally:
                    client.close()
            steps.finish("verify", f"登录成功，读取到 {len(inbounds)} 个入站")
        else:
            if payload.get("issue_certificate") and domain:
                current = "certificate"
                steps.start("certificate", "申请 TLS 证书（Let's Encrypt DNS-01）")
                certificate_base = {
                    "DOMAIN": domain,
                    "EMAIL": payload.get("email") or "",
                    "ACME_VERSION": settings.vps_acme_version,
                    "ACME_SHA256": settings.vps_acme_sha256,
                    "CERT_DIR": cert_dir,
                    "RELOAD_CMD": RELOAD_COMMAND,
                }
                run_script(
                    session,
                    "issue_cert",
                    {**certificate_base, "CF_TOKEN": cf_token or "", "STAGING": "1"},
                    timeout=settings.vps_cert_timeout,
                )
                certificate = run_script(
                    session,
                    "issue_cert",
                    {**certificate_base, "CF_TOKEN": cf_token or "", "STAGING": "0"},
                    timeout=settings.vps_cert_timeout,
                ).data
                steps.finish("certificate", f"到期 {certificate.get('not_after') or '未知'}")

            current = "panel"
            steps.start("panel", "下载并安装 3x-ui")
            web_base_path = "/" + secrets.token_hex(4)
            listen_ip = "127.0.0.1" if payload.get("access_mode") == "tunnel" else ""
            install = run_script(
                session,
                "install_xui",
                {
                    "XUI_VERSION": settings.vps_xui_version,
                    "XUI_SHA256": _xui_sha256(settings, settings.vps_xui_version, arch),
                    "PANEL_PORT": str(panel_port),
                    "WEB_BASE_PATH": web_base_path,
                    "PANEL_USER": username,
                    "PANEL_PASSWORD": password,
                    "LISTEN_IP": listen_ip,
                    "CERT_FULLCHAIN": f"{cert_dir}/fullchain.pem" if certificate else "",
                    "CERT_KEY": f"{cert_dir}/privkey.pem" if certificate else "",
                    "BACKUP_DIR": "/opt/proxyhub/backups",
                },
                timeout=settings.vps_install_timeout,
            ).data
            steps.finish("panel", f"3x-ui {install.get('version') or settings.vps_xui_version}")

            current = "verify"
            steps.start("verify", "验证面板登录与接口")
            panel_scheme = "https" if certificate else "http"
            client = XuiPanelClient(
                session,
                port=panel_port,
                base_path=web_base_path,
                scheme=panel_scheme,
                username=username,
                password=password,
                host_header=domain,
            )
            try:
                client.login()
                inbounds = client.list_inbounds()
            finally:
                client.close()
            steps.finish("verify", f"登录成功，读取到 {len(inbounds)} 个入站")

        current = "persist"
        steps.start("persist", "保存面板记录")
        panel_domain = None if is_sui else domain
        panel = VpsPanel(
            server_id=server.id,
            kind=panel_kind,
            version=install.get("version")
            or (settings.vps_sui_version if is_sui else settings.vps_xui_version),
            scheme=panel_scheme,
            port=panel_port,
            web_base_path=web_base_path,
            access_mode=payload.get("access_mode") or ("tunnel" if is_sui else "public"),
            domain=panel_domain,
            username=username,
            password=password,
            status=VpsPanelStatus.installed.value,
            last_login_at=utcnow(),
            last_login_ok=True,
            last_error=None,
        )
        db.add(panel)
        db.flush()

        certificate_id = None
        if certificate:
            cert = VpsCertificate(
                server_id=server.id,
                panel_id=panel.id,
                domain=domain or "",
                purpose="panel",
                mode="dns-01",
                provider="cloudflare",
                cert_path=certificate.get("cert_path") or f"{cert_dir}/fullchain.pem",
                key_path=certificate.get("key_path") or f"{cert_dir}/privkey.pem",
                issuer=certificate.get("issuer"),
                not_after=_parse_iso(certificate.get("not_after")),
                fingerprint=certificate.get("fingerprint"),
                status=certificate_status_for(_parse_iso(certificate.get("not_after"))),
                auto_renew=True,
                last_renewed_at=utcnow(),
                last_checked_at=utcnow(),
            )
            db.add(cert)
            db.flush()
            certificate_id = cert.id

        operation.panel_id = panel.id
        operation.result = {
            "kind": panel_kind,
            "panel_id": panel.id,
            "panel_port": panel_port,
            "web_base_path": web_base_path,
            "access_mode": payload.get("access_mode"),
            "domain": panel_domain,
            "listen_addr": (
                f"{listen_ip}:{panel_port}"
                if is_sui and listen_ip
                else install.get("listen_addr")
            ),
            "certificate_id": certificate_id,
            "not_after": certificate.get("not_after") if certificate else None,
        }
        operation.status = VpsOperationStatus.succeeded.value
        operation.error = None
        operation.finished_at = utcnow()
        operation.duration_ms = int((time.monotonic() - started) * 1000)
        db.commit()
        steps.finish("persist", "安装完成")
    except ServiceError as exc:
        db.rollback()
        _fail(db, operation, steps, current, exc.message, started)
    except Exception as exc:  # noqa: BLE001 - 未知错误也要落库
        db.rollback()
        logger.exception("安装任务异常（operation=%s）", operation_id)
        _fail(db, operation, steps, current, f"未预期的错误：{str(exc)[:300]}", started)
    finally:
        if session is not None:
            session.close()
        db.close()


def _running_certificate_operation(
    db: Session, certificate: VpsCertificate, actions: tuple[str, ...]
) -> VpsOperation | None:
    """按域名判断同一张证书是否已有任务在跑。

    证书可能没有 panel_id（纯节点证书），所以不能只按 panel_id 判断。
    """

    rows = db.scalars(
        select(VpsOperation).where(
            VpsOperation.server_id == certificate.server_id,
            VpsOperation.action.in_(actions),
            VpsOperation.status == VpsOperationStatus.running.value,
        )
    ).all()
    for row in rows:
        params = row.params or {}
        if params.get("certificate_id") == certificate.id:
            return row
        if params.get("domain") == certificate.domain:
            return row
    return None


def start_renew(
    db: Session, certificate: VpsCertificate, *, scheduled: bool = False, force: bool = True
) -> VpsOperation:
    running = _running_certificate_operation(
        db, certificate, ("renew_cert", "sync_certificate")
    )
    if running is not None:
        raise ConflictError("该证书已有续期或同步任务在执行")

    operation = VpsOperation(
        server_id=certificate.server_id,
        panel_id=certificate.panel_id,
        action="renew_cert",
        status=VpsOperationStatus.running.value,
        params={
            "domain": certificate.domain,
            "certificate_id": certificate.id,
            "scheduled": scheduled,
            "force": force,
        },
        steps=[],
        result={},
        started_at=utcnow(),
    )
    db.add(operation)
    db.commit()
    db.refresh(operation)

    operation_id = operation.id
    certificate_id = certificate.id
    jobs.submit(lambda: _run_renew(operation_id, certificate_id, force=force))
    return operation


def _run_renew(operation_id: int, certificate_id: int, *, force: bool = True) -> None:
    db = get_session_factory()()
    started = time.monotonic()
    operation = db.get(VpsOperation, operation_id)
    certificate = db.get(VpsCertificate, certificate_id)
    if operation is None or certificate is None:
        db.close()
        return

    settings = get_settings()
    steps = StepRecorder(db, operation)
    session = None
    current = "renew"
    try:
        steps.start("renew", "执行证书续期")
        server = db.get(VpsServer, certificate.server_id)
        if server is None:
            raise NotFoundError("服务器不存在")
        connection = cloudflare_service.get_connection(db)
        cf_token = connection.api_token if connection is not None else ""
        session = open_server_session(server)
        data = run_script(
            session,
            "renew_cert",
            {
                "DOMAIN": certificate.domain,
                "ACME_VERSION": settings.vps_acme_version,
                "CERT_DIR": certificate.cert_path.rsplit("/", 1)[0],
                # Token 轮换后，手动续期会同步刷新服务器上的 dns.env；为空时沿用旧文件。
                "CF_TOKEN": cf_token or "",
                "FORCE": "1" if force else "0",
            },
            timeout=settings.vps_cert_timeout,
        ).data
        certificate.not_after = _parse_iso(data.get("not_after"))
        certificate.fingerprint = data.get("fingerprint")
        certificate.status = certificate_status_for(certificate.not_after)
        certificate.last_renewed_at = utcnow()
        certificate.last_checked_at = utcnow()
        certificate.last_error = None
        steps.finish("renew", f"新到期时间 {data.get('not_after') or '未知'}")
        # 先落库，确保后续同步失败时仍保留真实的新证书信息。
        db.commit()

        current = "sync"
        steps.start("sync", "同步面板、TLS 入站、Hysteria2 pin 与 Mihomo 配置")
        sync_result = certificate_manager.sync_certificate(
            db, certificate, session=session, settings=settings
        )
        steps.finish(
            "sync",
            f"入站 {len(sync_result.get('inbounds') or [])} 个，节点 {len(sync_result.get('nodes') or [])} 个",
        )

        operation.status = VpsOperationStatus.succeeded.value
        operation.result = {
            "not_after": data.get("not_after"),
            "fingerprint": data.get("fingerprint"),
            "sync": sync_result,
        }
        operation.finished_at = utcnow()
        operation.duration_ms = int((time.monotonic() - started) * 1000)
        db.commit()
    except ServiceError as exc:
        db.rollback()
        certificate.last_error = (
            f"同步失败：{exc.message}" if current == "sync" else exc.message
        )[:500]
        certificate.last_checked_at = utcnow()
        if current in {"renew", "sync"}:
            certificate.status = (
                VpsCertificateStatus.failed.value
                if current == "renew"
                else certificate.status
            )
        _fail(db, operation, steps, current, exc.message, started)
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        logger.exception("续期任务异常（operation=%s）", operation_id)
        message = f"同步失败：{str(exc)}" if current == "sync" else str(exc)
        certificate.last_error = message[:500]
        certificate.last_checked_at = utcnow()
        _fail(db, operation, steps, current, f"未预期的错误：{str(exc)[:300]}", started)
    finally:
        if session is not None:
            session.close()
        db.close()


def start_sync(db: Session, certificate: VpsCertificate) -> VpsOperation:
    running = _running_certificate_operation(
        db, certificate, ("renew_cert", "sync_certificate")
    )
    if running is not None:
        raise ConflictError("该证书已有续期或同步任务在执行")

    operation = VpsOperation(
        server_id=certificate.server_id,
        panel_id=certificate.panel_id,
        action="sync_certificate",
        status=VpsOperationStatus.running.value,
        params={"domain": certificate.domain, "certificate_id": certificate.id},
        steps=[],
        result={},
        started_at=utcnow(),
    )
    db.add(operation)
    db.commit()
    db.refresh(operation)

    operation_id = operation.id
    certificate_id = certificate.id
    jobs.submit(lambda: _run_sync(operation_id, certificate_id))
    return operation


def _run_sync(operation_id: int, certificate_id: int) -> None:
    db = get_session_factory()()
    started = time.monotonic()
    operation = db.get(VpsOperation, operation_id)
    certificate = db.get(VpsCertificate, certificate_id)
    if operation is None or certificate is None:
        db.close()
        return

    settings = get_settings()
    steps = StepRecorder(db, operation)
    current = "sync"
    try:
        steps.start("sync", "同步面板、TLS 入站、Hysteria2 pin 与 Mihomo 配置")
        result = certificate_manager.sync_certificate(db, certificate, settings=settings)
        certificate.last_checked_at = utcnow()
        certificate.last_error = None
        steps.finish(
            "sync",
            f"入站 {len(result.get('inbounds') or [])} 个，节点 {len(result.get('nodes') or [])} 个",
        )
        operation.status = VpsOperationStatus.succeeded.value
        operation.result = {"sync": result}
        operation.finished_at = utcnow()
        operation.duration_ms = int((time.monotonic() - started) * 1000)
        db.commit()
    except ServiceError as exc:
        db.rollback()
        certificate.last_error = f"同步失败：{exc.message}"[:500]
        certificate.last_checked_at = utcnow()
        _fail(db, operation, steps, current, exc.message, started)
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        logger.exception("证书同步任务异常（operation=%s）", operation_id)
        certificate.last_error = f"同步失败：{str(exc)}"[:500]
        certificate.last_checked_at = utcnow()
        _fail(db, operation, steps, current, f"未预期的错误：{str(exc)[:300]}", started)
    finally:
        db.close()


def start_issue(
    db: Session,
    server: VpsServer,
    *,
    domain: str,
    email: str | None = None,
    staging: bool = False,
    bind: bool = True,
) -> VpsOperation:
    """为已登记服务器签发/接管一张共享证书。"""

    normalized = domain.strip().lower().rstrip(".")
    if not normalized:
        raise ValidationError("域名不能为空")

    rows = db.scalars(
        select(VpsOperation).where(
            VpsOperation.server_id == server.id,
            VpsOperation.action == "issue_cert",
            VpsOperation.status == VpsOperationStatus.running.value,
        )
    ).all()
    for row in rows:
        if (row.params or {}).get("domain") == normalized:
            raise ConflictError("该域名的证书签发任务正在执行")

    operation = VpsOperation(
        server_id=server.id,
        action="issue_cert",
        status=VpsOperationStatus.running.value,
        params={
            "domain": normalized,
            "staging": staging,
            "bind": bind,
            "email_provided": bool(email),
        },
        steps=[],
        result={},
        started_at=utcnow(),
    )
    db.add(operation)
    db.commit()
    db.refresh(operation)

    operation_id = operation.id
    server_id = server.id
    jobs.submit(
        lambda: _run_issue(
            operation_id,
            server_id,
            normalized,
            email,
            staging,
            bind,
        )
    )
    return operation


def _run_issue(
    operation_id: int,
    server_id: int,
    domain: str,
    email: str | None,
    staging: bool,
    bind: bool,
) -> None:
    db = get_session_factory()()
    started = time.monotonic()
    operation = db.get(VpsOperation, operation_id)
    server = db.get(VpsServer, server_id)
    if operation is None or server is None:
        db.close()
        return

    settings = get_settings()
    steps = StepRecorder(db, operation)
    session = None
    current = "staging"
    try:
        connection = cloudflare_service.get_connection(db)
        cf_token = connection.api_token if connection is not None else None
        if not cf_token:
            raise ValidationError(
                "申请证书需要先在「Cloudflare DNS」页面配置 API Token（Zone:Read + DNS:Edit）"
            )

        cert_dir = certificate_manager.canonical_cert_dir(domain)
        base_params = {
            "DOMAIN": domain,
            "EMAIL": email or "",
            "ACME_VERSION": settings.vps_acme_version,
            "ACME_SHA256": settings.vps_acme_sha256,
            "CERT_DIR": cert_dir,
            "RELOAD_CMD": RELOAD_COMMAND,
            "CF_TOKEN": cf_token,
        }
        session = open_server_session(server)

        steps.start("staging", "Let's Encrypt staging 测试签发")
        run_script(
            session,
            "issue_cert",
            {**base_params, "STAGING": "1"},
            timeout=settings.vps_cert_timeout,
        )
        steps.finish("staging", "测试签发通过")

        if staging:
            operation.status = VpsOperationStatus.succeeded.value
            operation.result = {"staging": True, "domain": domain}
            operation.finished_at = utcnow()
            operation.duration_ms = int((time.monotonic() - started) * 1000)
            db.commit()
            return

        current = "issue"
        steps.start("issue", "Let's Encrypt 正式签发")
        data = run_script(
            session,
            "issue_cert",
            {**base_params, "STAGING": "0"},
            timeout=settings.vps_cert_timeout,
        ).data
        steps.finish("issue", f"到期 {data.get('not_after') or '未知'}")

        not_after = _parse_iso(data.get("not_after"))
        if not_after is None:
            raise ServiceError("签发结果缺少有效到期时间")

        panel = db.scalar(
            select(VpsPanel).where(
                VpsPanel.server_id == server.id,
                VpsPanel.status == VpsPanelStatus.installed.value,
                func.lower(VpsPanel.domain) == domain,
            )
        )
        certificate = db.scalar(
            select(VpsCertificate)
            .where(
                VpsCertificate.server_id == server.id,
                func.lower(VpsCertificate.domain) == domain,
            )
            .order_by(VpsCertificate.id)
        )
        if certificate is None:
            certificate = VpsCertificate(
                server_id=server.id,
                panel_id=panel.id if panel is not None else None,
                domain=domain,
                purpose="shared",
                mode="dns-01",
                provider="cloudflare",
                cert_path=data.get("cert_path") or f"{cert_dir}/fullchain.pem",
                key_path=data.get("key_path") or f"{cert_dir}/privkey.pem",
            )
            db.add(certificate)
        else:
            certificate.panel_id = panel.id if panel is not None else certificate.panel_id
            certificate.domain = domain
            certificate.purpose = "shared"
            certificate.mode = "dns-01"
            certificate.provider = "cloudflare"
            certificate.cert_path = data.get("cert_path") or certificate.cert_path
            certificate.key_path = data.get("key_path") or certificate.key_path

        certificate.issuer = data.get("issuer") or certificate.issuer
        certificate.not_before = None
        certificate.not_after = not_after
        certificate.fingerprint = data.get("fingerprint") or certificate.fingerprint
        certificate.status = certificate_status_for(not_after)
        certificate.auto_renew = True
        certificate.last_renewed_at = utcnow()
        certificate.last_checked_at = utcnow()
        certificate.last_error = None
        db.commit()
        db.refresh(certificate)

        sync_result: dict[str, Any] | None = None
        if bind:
            current = "sync"
            steps.start("sync", "同步面板、TLS 入站、Hysteria2 pin 与 Mihomo 配置")
            sync_result = certificate_manager.sync_certificate(
                db, certificate, session=session, settings=settings
            )
            steps.finish(
                "sync",
                f"入站 {len(sync_result.get('inbounds') or [])} 个，节点 {len(sync_result.get('nodes') or [])} 个",
            )

        operation.panel_id = certificate.panel_id
        operation.status = VpsOperationStatus.succeeded.value
        operation.result = {
            "certificate_id": certificate.id,
            "domain": domain,
            "cert_path": certificate.cert_path,
            "key_path": certificate.key_path,
            "not_after": data.get("not_after"),
            "fingerprint": certificate.fingerprint,
            "sync": sync_result,
        }
        operation.finished_at = utcnow()
        operation.duration_ms = int((time.monotonic() - started) * 1000)
        db.commit()
    except ServiceError as exc:
        db.rollback()
        if current == "sync":
            _mark_sync_failure(db, server_id, domain, exc.message)
        _fail(db, operation, steps, current, exc.message, started)
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        logger.exception("证书签发任务异常（operation=%s）", operation_id)
        if current == "sync":
            _mark_sync_failure(db, server_id, domain, str(exc))
        _fail(db, operation, steps, current, f"未预期的错误：{str(exc)[:300]}", started)
    finally:
        if session is not None:
            session.close()
        db.close()
