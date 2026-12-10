"""证书资产与消费方同步（方案 A）。

一张证书对应一台服务器上的一个域名，统一存放在
``/etc/proxyhub/certs/<domain>/``。同步范围只包括 3x-ui 自身：

* 3x-ui 面板登录证书（面板直连 HTTPS 时）；
* 3x-ui 中所有 TLS 入站；
* 节点管理里的 Hysteria2 证书 pin；
* 重新生成 Mihomo 配置。

不处理 1Panel/OpenResty 等外部反向代理。
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import shlex
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.models.mixins import as_utc, utcnow
from app.models.node import Node
from app.models.vps import (
    VpsCamouflageSite,
    VpsCertificate,
    VpsCertificateStatus,
    VpsPanel,
    VpsPanelStatus,
    VpsServer,
)
from app.services import config_generation_service
from app.services.errors import NotFoundError, ServiceError
from app.services.share_link_parser import compute_fingerprint, normalize_params
from app.services.vps.certificates import read_certificate_file
from app.services.vps.errors import PanelUnavailableError, RemoteCommandError
from app.services.vps import camouflage
from app.services.vps.service import certificate_status_for, open_server_session
from app.services.vps.ssh import SshSession
from app.services.vps.xui import XuiInbound, XuiPanelClient

logger = logging.getLogger(__name__)

CERT_BASE_DIR = "/etc/proxyhub/certs"
RENEW_BEFORE_DAYS = 30
TLS_SECURITY = "tls"
# 3x-ui 的入站协议名是 hysteria，节点管理里的协议名是 hysteria2；
# 这里统一兼容两种写法，避免证书 pin 同步和绑定检查漏掉 Hysteria2。
HYSTERIA_PROTOCOLS = {"hysteria", "hysteria2"}
QUIC_PROTOCOLS = HYSTERIA_PROTOCOLS | {"tuic"}
TLS_PROTOCOLS = {"vless", "vmess", "trojan", "anytls"} | QUIC_PROTOCOLS


def _normalized_protocol(value: object | None) -> str:
    return str(value or "").strip().lower()


def canonical_cert_dir(domain: str) -> str:
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned or "/" in cleaned or " " in cleaned or len(cleaned) > 255:
        raise ServiceError("域名不合法，无法生成证书目录")
    return f"{CERT_BASE_DIR}/{cleaned}"


def normalize_fingerprint(value: str | None) -> str:
    return (value or "").replace(":", "").strip().lower()


@dataclass(frozen=True)
class CertificateCheck:
    certificate_id: int
    changed: bool
    needs_renewal: bool
    needs_sync: bool
    days_remaining: int | None
    not_after: datetime | None
    error: str | None = None


@dataclass(frozen=True)
class SyncOutcome:
    panel: dict[str, Any]
    inbounds: list[dict[str, Any]]
    nodes: list[dict[str, Any]]
    camouflage_sites: list[dict[str, Any]]
    warnings: list[str]
    config_path: str | None
    node_count: int | None
    restarted: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "panel": self.panel,
            "inbounds": self.inbounds,
            "nodes": self.nodes,
            "camouflage_sites": self.camouflage_sites,
            "warnings": self.warnings,
            "config_path": self.config_path,
            "node_count": self.node_count,
            "restarted": self.restarted,
        }


def list_certificates_for_monitor(db: Session) -> list[VpsCertificate]:
    """巡检所有已登记证书；外部证书只更新状态，不会自动续期。"""

    return list(
        db.scalars(
            select(VpsCertificate).order_by(VpsCertificate.not_after, VpsCertificate.id)
        ).all()
    )


def resolve_panel(db: Session, certificate: VpsCertificate) -> VpsPanel | None:
    if certificate.panel_id is not None:
        panel = db.get(VpsPanel, certificate.panel_id)
        if panel is not None:
            return panel
    candidates = list(
        db.scalars(
            select(VpsPanel)
            .where(
                VpsPanel.server_id == certificate.server_id,
                VpsPanel.status == VpsPanelStatus.installed.value,
            )
            .order_by(VpsPanel.id)
        ).all()
    )
    if not candidates:
        return None
    domain = certificate.domain.strip().lower().rstrip(".")
    for panel in candidates:
        if (panel.domain or "").strip().lower().rstrip(".") == domain:
            return panel
    return candidates[0]


def resolve_shared_certificate(db: Session, panel: VpsPanel) -> VpsCertificate | None:
    """为面板选择应复用的共享证书。

    优先匹配面板域名；没有域名时，仅在该服务器只有一张共享证书时复用，
    避免在多个域名之间猜错。
    """

    rows = list(
        db.scalars(
            select(VpsCertificate)
            .where(VpsCertificate.server_id == panel.server_id)
            .order_by(VpsCertificate.id)
        ).all()
    )
    if not rows:
        return None
    domain = (panel.domain or "").strip().lower().rstrip(".")
    if domain:
        for certificate in rows:
            if certificate.domain.strip().lower().rstrip(".") == domain:
                return certificate
    shared = [item for item in rows if item.purpose == "shared"]
    if len(shared) == 1:
        return shared[0]
    if len(rows) == 1:
        return rows[0]
    return None


def should_bind_panel(certificate: VpsCertificate, panel: VpsPanel) -> bool:
    """只有面板直连 HTTPS 且域名一致时才写入面板证书。

    access_mode=tunnel 表示面板只监听 127.0.0.1，由外部反代终止 TLS；
    这种情况不属于方案 A，不能强行把面板切到 HTTPS。
    """

    if panel.access_mode == "tunnel":
        return False
    domain = (panel.domain or "").strip().lower().rstrip(".")
    return bool(domain) and domain == certificate.domain.strip().lower().rstrip(".")


def apply_certificate_to_stream(
    stream: dict[str, Any],
    *,
    cert_path: str,
    key_path: str,
    fingerprint: str | None,
    protocol: str,
) -> tuple[dict[str, Any], bool]:
    """把证书写入入站 streamSettings；返回新配置和是否有变化。"""

    updated = copy.deepcopy(stream if isinstance(stream, dict) else {})
    before = json.dumps(updated, sort_keys=True, ensure_ascii=False)

    tls = updated.get("tlsSettings")
    if not isinstance(tls, dict):
        tls = {}
        updated["tlsSettings"] = tls

    certificates = tls.get("certificates")
    entry: dict[str, Any] = {}
    if isinstance(certificates, list) and certificates and isinstance(certificates[0], dict):
        entry = copy.deepcopy(certificates[0])
    entry["certificateFile"] = cert_path
    entry["keyFile"] = key_path
    tls["certificates"] = [entry]

    if _normalized_protocol(protocol) in HYSTERIA_PROTOCOLS and fingerprint:
        options = tls.get("settings")
        if not isinstance(options, dict):
            options = {}
            tls["settings"] = options
        options["pinnedPeerCertSha256"] = [normalize_fingerprint(fingerprint)]

    after = json.dumps(updated, sort_keys=True, ensure_ascii=False)
    return updated, before != after


def check_certificate(
    db: Session,
    certificate: VpsCertificate,
    *,
    session: SshSession | None = None,
) -> CertificateCheck:
    """通过 SSH 读取证书真实元数据并刷新数据库状态。"""

    own_session = session is None
    if own_session:
        server = db.get(VpsServer, certificate.server_id)
        if server is None:
            raise NotFoundError("服务器不存在")
        session = open_server_session(server)

    try:
        try:
            scanned = read_certificate_file(
                session,
                certificate.cert_path,
                certificate.key_path,
                domain_hint=certificate.domain,
            )
        except (ServiceError, PanelUnavailableError, RemoteCommandError) as exc:
            certificate.last_checked_at = utcnow()
            certificate.last_error = str(exc)[:500]
            db.commit()
            days = None
            if certificate.not_after is not None:
                days = (as_utc(certificate.not_after) - utcnow()).days
            return CertificateCheck(
                certificate_id=certificate.id,
                changed=False,
                needs_renewal=False,
                needs_sync=False,
                days_remaining=days,
                not_after=certificate.not_after,
                error=str(exc),
            )

        previous_error = certificate.last_error or ""
        needs_sync = previous_error.startswith("同步失败")
        old_fingerprint = normalize_fingerprint(certificate.fingerprint)
        new_fingerprint = normalize_fingerprint(scanned.fingerprint)
        changed = bool(old_fingerprint and new_fingerprint and old_fingerprint != new_fingerprint)

        certificate.domain = scanned.domain or certificate.domain
        certificate.cert_path = scanned.cert_path
        certificate.key_path = scanned.key_path
        certificate.issuer = scanned.issuer
        certificate.not_before = scanned.not_before
        certificate.not_after = scanned.not_after
        certificate.fingerprint = scanned.fingerprint
        certificate.status = certificate_status_for(scanned.not_after)
        certificate.last_checked_at = utcnow()
        if not needs_sync:
            certificate.last_error = None
        db.commit()

        days = (as_utc(scanned.not_after) - utcnow()).days
        needs_renewal = bool(
            certificate.auto_renew
            and certificate.provider != "external"
            and days <= RENEW_BEFORE_DAYS
        )
        return CertificateCheck(
            certificate_id=certificate.id,
            changed=changed,
            needs_renewal=needs_renewal,
            needs_sync=needs_sync,
            days_remaining=days,
            not_after=scanned.not_after,
        )
    finally:
        if own_session:
            session.close()


def _panel_client(session: SshSession, panel: VpsPanel) -> XuiPanelClient:
    return XuiPanelClient(
        session,
        port=panel.port,
        base_path=panel.web_base_path,
        scheme=panel.scheme,
        username=panel.username,
        password=panel.password or "",
        host_header=panel.domain,
    )


def _install_panel_certificate(session: SshSession, certificate: VpsCertificate) -> None:
    cert = shlex.quote(certificate.cert_path)
    key = shlex.quote(certificate.key_path)
    commands = (
        f"/usr/local/x-ui/x-ui cert -webCert {cert} -webCertKey {key} 2>&1",
        f"x-ui cert -webCert {cert} -webCertKey {key} 2>&1",
    )
    last_detail = ""
    for command in commands:
        result = session.run(command, timeout=60)
        if result.exit_code == 0:
            return
        last_detail = (result.stderr or result.stdout).strip()[:300]
    raise RemoteCommandError(f"面板证书写入失败：{last_detail or 'x-ui cert 执行失败'}")


def _restart_xui(session: SshSession) -> None:
    result = session.run("systemctl restart x-ui 2>&1", timeout=120)
    if result.exit_code != 0:
        detail = (result.stderr or result.stdout).strip()[:300]
        raise RemoteCommandError(f"3x-ui 重启失败：{detail or 'systemctl 返回非零'}")
    time.sleep(2)


def _panel_login_ok(session: SshSession, panel: VpsPanel) -> bool:
    client = _panel_client(session, panel)
    try:
        client.login()
        return True
    except Exception:  # noqa: BLE001 - 登录失败只作为验收信息
        return False
    finally:
        client.close()


def _sync_hysteria2_pins(
    db: Session,
    certificate: VpsCertificate,
    panel: VpsPanel,
    server: VpsServer,
    inbounds: list[XuiInbound],
) -> tuple[list[dict[str, Any]], list[str]]:
    fingerprint = normalize_fingerprint(certificate.fingerprint)
    if not fingerprint:
        return [], ["证书指纹为空，跳过 Hysteria2 pin 同步"]

    hosts = {
        server.host.strip().lower(),
        (panel.domain or "").strip().lower().rstrip("."),
        certificate.domain.strip().lower().rstrip("."),
    }
    hosts.discard("")
    updated: list[dict[str, Any]] = []
    warnings: list[str] = []

    for inbound in inbounds:
        if _normalized_protocol(inbound.protocol) not in HYSTERIA_PROTOCOLS:
            continue
        nodes = db.scalars(
            select(Node).where(
                Node.protocol == "hysteria2",
                Node.port == inbound.port,
            )
        ).all()
        for node in nodes:
            if node.server.strip().lower() not in hosts:
                continue
            params = dict(node.params or {})
            if normalize_fingerprint(str(params.get("pin_sha256") or "")) == fingerprint:
                continue
            params["pin_sha256"] = fingerprint
            try:
                normalized = normalize_params("hysteria2", params)
            except Exception as exc:  # noqa: BLE001 - 单节点异常不影响其他节点
                warnings.append(f"节点 {node.id} 参数规范化失败：{type(exc).__name__}")
                continue
            new_fingerprint = compute_fingerprint(
                "hysteria2", node.server, node.port, normalized
            )
            duplicate = db.scalar(
                select(Node).where(Node.fingerprint == new_fingerprint, Node.id != node.id)
            )
            if duplicate is not None:
                warnings.append(
                    f"节点 {node.id} 更新 pin 后与节点 {duplicate.id} 重复，已跳过"
                )
                continue
            node.params = normalized
            node.fingerprint = new_fingerprint
            updated.append(
                {
                    "node_id": node.id,
                    "name": node.name,
                    "port": node.port,
                    "pin_sha256": fingerprint,
                }
            )
    return updated, warnings


def verify_tls_endpoint(
    host: str,
    port: int,
    domain: str,
    fingerprint: str | None,
    *,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """从 ProxyHub 侧直连节点端口，比对证书指纹。"""

    expected = normalize_fingerprint(fingerprint)
    if not host or port <= 0 or not expected:
        return {"ok": False, "skipped": True, "detail": "缺少主机、端口或指纹"}
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=domain) as tls:
                der = tls.getpeercert(binary_form=True)
        actual = hashlib.sha256(der or b"").hexdigest()
        return {
            "ok": actual == expected,
            "skipped": False,
            "actual": actual,
            "expected": expected,
        }
    except Exception as exc:  # noqa: BLE001 - 验收失败不应让同步任务整体失败
        return {"ok": False, "skipped": False, "detail": type(exc).__name__}


def _resolve_host(value: str) -> str:
    host = (value or "").strip()
    if host.startswith("[") and "]" in host:
        return host[1 : host.index("]")]
    return host


def sync_certificate(
    db: Session,
    certificate: VpsCertificate,
    *,
    session: SshSession | None = None,
    restart: bool = True,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """把证书同步到面板、所有 TLS 入站、Hysteria2 pin 与 Mihomo 配置。"""

    settings = settings or get_settings()
    server = db.get(VpsServer, certificate.server_id)
    if server is None:
        raise NotFoundError("服务器不存在")

    own_session = session is None
    if own_session:
        session = open_server_session(server)

    panel = resolve_panel(db, certificate)
    inbounds_result: list[dict[str, Any]] = []
    nodes_result: list[dict[str, Any]] = []
    camouflage_result: dict[str, Any] = {"sites": [], "warnings": []}
    warnings: list[str] = []
    panel_result: dict[str, Any] = {"bound": False, "reason": "未找到面板"}
    restarted = False

    try:
        if panel is not None:
            client = _panel_client(session, panel)
            touched: list[XuiInbound] = []
            try:
                client.login()
                for inbound in client.list_inbounds():
                    stream = inbound.stream_settings
                    if str(stream.get("security", "")).strip().lower() != TLS_SECURITY:
                        continue
                    updated_stream, changed = apply_certificate_to_stream(
                        stream,
                        cert_path=certificate.cert_path,
                        key_path=certificate.key_path,
                        fingerprint=certificate.fingerprint,
                        protocol=inbound.protocol,
                    )
                    if changed:
                        payload = dict(inbound.raw)
                        payload["streamSettings"] = json.dumps(
                            updated_stream, ensure_ascii=False
                        )
                        client.update_inbound(inbound.id, payload)
                    touched.append(inbound)
                    inbounds_result.append(
                        {
                            "inbound_id": inbound.id,
                            "remark": inbound.remark,
                            "protocol": inbound.protocol,
                            "port": inbound.port,
                            "listen": inbound.listen,
                            "changed": changed,
                        }
                    )
            finally:
                client.close()

            if should_bind_panel(certificate, panel):
                _install_panel_certificate(session, certificate)
                panel.scheme = "https"
                panel_result = {
                    "bound": True,
                    "panel_id": panel.id,
                    "domain": panel.domain,
                    "port": panel.port,
                }
            elif panel.access_mode == "tunnel":
                panel_result = {
                    "bound": False,
                    "panel_id": panel.id,
                    "reason": "面板通过 SSH 隧道/外部反代访问，方案 A 不修改其证书",
                }
            else:
                panel_result = {
                    "bound": False,
                    "panel_id": panel.id,
                    "reason": "面板域名与证书域名不一致",
                }

            nodes_result, pin_warnings = _sync_hysteria2_pins(
                db, certificate, panel, server, touched
            )
            warnings.extend(pin_warnings)
            db.commit()

            if restart:
                _restart_xui(session)
                restarted = True

            if panel_result.get("bound"):
                panel_result["login_ok"] = _panel_login_ok(session, panel)

            for item in inbounds_result:
                if item["listen"].startswith("127.") or item["listen"].startswith("::1"):
                    item["verification"] = {
                        "ok": False,
                        "skipped": True,
                        "detail": "入站只监听本机回环地址",
                    }
                    continue
                if _normalized_protocol(item.get("protocol")) in QUIC_PROTOCOLS:
                    item["verification"] = {
                        "ok": False,
                        "skipped": True,
                        "detail": "UDP/QUIC 入站无法用 TCP 握手验证证书",
                    }
                    continue
                item["verification"] = verify_tls_endpoint(
                    _resolve_host(server.host),
                    int(item["port"]),
                    certificate.domain,
                    certificate.fingerprint,
                )

        camouflage_result = camouflage.sync_certificate_sites(
            db, certificate, session=session
        )
        warnings.extend(camouflage_result.get("warnings") or [])

        try:
            saved = config_generation_service.generate_and_save(db, settings)
            config_path = str(saved.path)
            node_count = saved.node_count
        except Exception as exc:  # noqa: BLE001 - 配置生成失败不推翻证书同步结果
            logger.exception("证书同步后重新生成 Mihomo 配置失败")
            config_path = None
            node_count = None
            warnings.append(f"Mihomo 配置重新生成失败：{type(exc).__name__}")

        db.commit()
        try:
            from app.services import onboarding_service

            gateway_result = onboarding_service.refresh_gateway_for_certificate(
                db, certificate, settings
            )
            if gateway_result is not None:
                warnings.extend(
                    []
                    if gateway_result.get("ok")
                    else [f"HTTPS 网关刷新失败：{gateway_result.get('detail')}"]
                )
        except Exception as exc:  # noqa: BLE001 - 网关刷新不推翻证书同步
            logger.exception("刷新首次引导 HTTPS 网关失败")
            warnings.append(f"HTTPS 网关刷新失败：{type(exc).__name__}")
        return SyncOutcome(
            panel=panel_result,
            inbounds=inbounds_result,
            nodes=nodes_result,
            camouflage_sites=camouflage_result.get("sites") or [],
            warnings=warnings,
            config_path=config_path,
            node_count=node_count,
            restarted=restarted,
        ).as_dict()
    finally:
        if own_session:
            session.close()


def inspect_bindings(
    db: Session, certificate: VpsCertificate
) -> dict[str, Any]:
    """读取面板当前证书、TLS 入站和 Hysteria2 pin 的同步状态。"""

    server = db.get(VpsServer, certificate.server_id)
    if server is None:
        raise NotFoundError("服务器不存在")
    panel = resolve_panel(db, certificate)
    expected = normalize_fingerprint(certificate.fingerprint)
    payload: dict[str, Any] = {
        "panel": {"exists": panel is not None, "bound": False, "detail": None},
        "inbounds": [],
        "nodes": [],
        "camouflage_sites": [
            {
                "id": site.id,
                "domain": site.domain,
                "status": site.status,
                "local_port": site.local_port,
                "reality_bound": site.reality_bound,
                "last_verified_at": (
                    site.last_verified_at.isoformat()
                    if site.last_verified_at is not None
                    else None
                ),
                "last_error": site.last_error,
            }
            for site in db.scalars(
                select(VpsCamouflageSite)
                .where(VpsCamouflageSite.certificate_id == certificate.id)
                .order_by(VpsCamouflageSite.id)
            ).all()
        ],
        "warnings": [],
    }
    if panel is None:
        return payload

    session = open_server_session(server)
    try:
        client = _panel_client(session, panel)
        try:
            client.login()
            inbounds = client.list_inbounds()
        finally:
            client.close()

        payload["panel"] = {
            "exists": True,
            "bound": bool(panel.domain)
            and panel.access_mode != "tunnel"
            and panel.domain.strip().lower().rstrip(".") == certificate.domain,
            "scheme": panel.scheme,
            "port": panel.port,
            "domain": panel.domain,
            "access_mode": panel.access_mode,
        }
        for inbound in inbounds:
            stream = inbound.stream_settings
            if str(stream.get("security", "")).strip().lower() != TLS_SECURITY:
                continue
            tls = stream.get("tlsSettings")
            tls = tls if isinstance(tls, dict) else {}
            certificates = tls.get("certificates")
            cert_entry = (
                certificates[0]
                if isinstance(certificates, list) and certificates and isinstance(certificates[0], dict)
                else {}
            )
            current_cert = str(cert_entry.get("certificateFile") or "")
            payload["inbounds"].append(
                {
                    "inbound_id": inbound.id,
                    "remark": inbound.remark,
                    "protocol": inbound.protocol,
                    "port": inbound.port,
                    "listen": inbound.listen,
                    "cert_path": current_cert,
                    "synced": current_cert == certificate.cert_path,
                }
            )

        inbound_ports = {item["port"] for item in payload["inbounds"]}
        hosts = {
            server.host.strip().lower(),
            (panel.domain or "").strip().lower().rstrip("."),
            certificate.domain.strip().lower().rstrip("."),
        }
        hosts.discard("")
        for node in db.scalars(select(Node).where(Node.protocol == "hysteria2")).all():
            if node.port not in inbound_ports:
                continue
            if node.server.strip().lower() not in hosts:
                continue
            payload["nodes"].append(
                {
                    "node_id": node.id,
                    "name": node.name,
                    "port": node.port,
                    "synced": normalize_fingerprint(str((node.params or {}).get("pin_sha256") or ""))
                    == expected,
                }
            )
        return payload
    finally:
        session.close()


