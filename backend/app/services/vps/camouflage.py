"""Reality 混淆网页部署、验证与证书同步。"""

from __future__ import annotations

import base64
import copy
import hashlib
import html
import logging
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_session_factory
from app.models.mixins import as_utc, utcnow
from app.models.vps import (
    PANEL_KIND_XUI,
    VpsCamouflageSite,
    VpsCamouflageSiteStatus,
    VpsCertificate,
    VpsCertificateStatus,
    VpsOperation,
    VpsOperationStatus,
    VpsPanel,
    VpsPanelStatus,
    VpsServer,
)
from app.schemas.camouflage import (
    CamouflageCheck,
    CamouflageSiteLaunch,
    CamouflageSiteRead,
    CamouflageSiteUpdate,
    CamouflageVerificationRead,
)
from app.services.errors import ConflictError, NotFoundError, ServiceError, ValidationError
from app.services.vps import jobs
from app.services.vps import service as vps_service
from app.services.vps.certificates import read_certificate_file
from app.services.vps.errors import PanelApiError
from app.services.vps.scripts import run_script
from app.services.vps.ssh import SshSession
from app.services.vps.xui import XuiPanelClient, build_inbound_payload

logger = logging.getLogger(__name__)

CAMOUFLAGE_ROOT = "/var/www/proxyhub-camouflage"
CAMOUFLAGE_CONFIG_ROOT = "/etc/nginx/conf.d"
CAMOUFLAGE_CONFIG_PREFIX = "proxyhub-camouflage-"
DEFAULT_LOCAL_PORT = 8443


@dataclass
class _StepRecorder:
    db: Session
    operation: VpsOperation

    def __post_init__(self) -> None:
        self.items: list[dict[str, Any]] = [
            dict(item) for item in (self.operation.steps or [])
        ]

    def start(self, key: str, label: str) -> None:
        self.items.append(
            {
                "key": key,
                "label": label,
                "status": "running",
                "detail": None,
                "started_at": utcnow().isoformat(),
                "finished_at": None,
            }
        )
        self._flush()

    def finish(
        self,
        key: str,
        detail: str | None = None,
        status: str = "succeeded",
    ) -> None:
        for item in reversed(self.items):
            if item.get("key") == key and item.get("status") == "running":
                item["status"] = status
                item["detail"] = detail
                item["finished_at"] = utcnow().isoformat()
                break
        self._flush()

    def _flush(self) -> None:
        self.operation.steps = [dict(item) for item in self.items]
        self.db.commit()


def _normalize_domain(value: str) -> str:
    return (value or "").strip().lower().rstrip(".")


def canonical_paths(domain: str) -> tuple[str, str]:
    normalized = _normalize_domain(domain)
    if not normalized or "/" in normalized or " " in normalized:
        raise ValidationError("域名不合法，无法生成混淆网页路径")
    return (
        f"{CAMOUFLAGE_ROOT}/{normalized}",
        f"{CAMOUFLAGE_CONFIG_ROOT}/{CAMOUFLAGE_CONFIG_PREFIX}{normalized}.conf",
    )


def render_site_html(site_title: str, site_description: str, domain: str) -> str:
    """生成不依赖外部资源的静态网页，所有动态文本均做 HTML 转义。"""

    title = html.escape(site_title.strip(), quote=True)
    description = html.escape(site_description.strip(), quote=True)
    safe_domain = html.escape(_normalize_domain(domain), quote=True)
    updated = utcnow().strftime("%Y-%m-%d")
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="{description}">
  <meta name="robots" content="index,follow">
  <title>{title}</title>
  <style>
    :root {{
      color-scheme: light;
      --ink: #24303a;
      --muted: #66727c;
      --line: #d9e0e4;
      --paper: #f7f8f5;
      --accent: #315c55;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--paper);
      color: var(--ink);
      font-family: "Noto Sans SC", "PingFang SC", "Microsoft YaHei", sans-serif;
      line-height: 1.85;
    }}
    main {{
      width: min(760px, calc(100% - 40px));
      margin: 0 auto;
      padding: 72px 0;
    }}
    header {{ border-bottom: 1px solid var(--line); padding-bottom: 32px; }}
    .eyebrow {{
      color: var(--accent);
      font-size: 12px;
      letter-spacing: .16em;
      text-transform: uppercase;
    }}
    h1 {{
      font-size: clamp(34px, 7vw, 58px);
      font-weight: 620;
      line-height: 1.2;
      margin: 10px 0 16px;
    }}
    .lead {{ color: var(--muted); font-size: 17px; margin: 0; max-width: 620px; }}
    section {{ padding: 34px 0 8px; }}
    h2 {{ font-size: 20px; margin: 0 0 12px; }}
    p {{ margin: 0 0 14px; }}
    dl {{
      display: grid;
      gap: 8px 20px;
      grid-template-columns: 88px minmax(0, 1fr);
      margin: 20px 0 0;
    }}
    dt {{ color: var(--muted); }}
    dd {{ margin: 0; overflow-wrap: anywhere; }}
    footer {{
      border-top: 1px solid var(--line);
      color: var(--muted);
      font-size: 12px;
      margin-top: 40px;
      padding-top: 18px;
    }}
    @media (max-width: 560px) {{
      main {{ padding: 44px 0; }}
      dl {{ grid-template-columns: 1fr; gap: 2px; }}
      dd {{ margin-bottom: 8px; }}
    }}
  </style>
</head>
<body>
  <main>
    <header>
      <div class="eyebrow">Independent notes · HTTPS</div>
      <h1>{title}</h1>
      <p class="lead">{description}</p>
    </header>
    <section>
      <h2>关于这里</h2>
      <p>{description}</p>
      <dl>
        <dt>域名</dt>
        <dd>{safe_domain}</dd>
        <dt>最近更新</dt>
        <dd>{updated}</dd>
        <dt>连接</dt>
        <dd>HTTPS</dd>
      </dl>
    </section>
    <footer>页面内容由站点维护者更新。</footer>
  </main>
</body>
</html>
"""


def list_sites(db: Session, server_id: int | None = None) -> list[VpsCamouflageSite]:
    statement = select(VpsCamouflageSite).order_by(VpsCamouflageSite.id.desc())
    if server_id is not None:
        statement = statement.where(VpsCamouflageSite.server_id == server_id)
    return list(db.scalars(statement).all())


def get_site(db: Session, site_id: int) -> VpsCamouflageSite:
    site = db.get(VpsCamouflageSite, site_id)
    if site is None:
        raise NotFoundError("混淆网页不存在")
    return site


def active_reality_profile(db: Session, server_id: int) -> tuple[str, int] | None:
    site = db.scalar(
        select(VpsCamouflageSite)
        .where(
            VpsCamouflageSite.server_id == server_id,
            VpsCamouflageSite.status == VpsCamouflageSiteStatus.active.value,
        )
        .order_by(VpsCamouflageSite.reality_bound.desc(), VpsCamouflageSite.id)
    )
    return (site.domain, site.local_port) if site is not None else None
def site_read(
    site: VpsCamouflageSite,
    *,
    server: VpsServer,
    certificate: VpsCertificate,
) -> CamouflageSiteRead:
    return CamouflageSiteRead(
        id=site.id,
        server_id=site.server_id,
        server_name=server.name,
        server_host=server.host,
        certificate_id=site.certificate_id,
        domain=site.domain,
        panel_id=site.panel_id,
        reality_inbound_id=site.reality_inbound_id,
        local_port=site.local_port,
        root_dir=site.root_dir,
        config_path=site.config_path,
        site_title=site.site_title,
        site_description=site.site_description,
        status=site.status,  # type: ignore[arg-type]
        reality_bound=site.reality_bound,
        certificate_status=vps_service.effective_certificate_status(
            certificate.status, as_utc(certificate.not_after)
        ),
        certificate_not_after=certificate.not_after,
        certificate_auto_renew=certificate.auto_renew,
        certificate_fingerprint=site.certificate_fingerprint
        or certificate.fingerprint,
        response_status=site.response_status,
        response_sha256=site.response_sha256,
        public_ip=site.public_ip,
        resolved_ips=list(site.resolved_ips or []),
        verification=dict(site.verification or {}),
        last_verified_at=site.last_verified_at,
        last_error=site.last_error,
        created_at=site.created_at,
        updated_at=site.updated_at,
    )


def _validate_certificate(db: Session, server_id: int, certificate_id: int) -> VpsCertificate:
    certificate = vps_service.get_certificate(db, certificate_id)
    if certificate.server_id != server_id:
        raise ValidationError("证书不属于所选服务器")
    if certificate.provider == "external" or not certificate.auto_renew:
        raise ValidationError(
            "混淆网页只能使用由 ProxyHub 自动续期的统一证书；"
            "请先在证书管理页签发或接管该域名"
        )
    domain = _normalize_domain(certificate.domain)
    expected_cert = f"/etc/proxyhub/certs/{domain}/fullchain.pem"
    expected_key = f"/etc/proxyhub/certs/{domain}/privkey.pem"
    if certificate.cert_path != expected_cert or certificate.key_path != expected_key:
        raise ValidationError("证书路径不是 ProxyHub 统一证书目录，不能用于混淆网页")
    not_after = as_utc(certificate.not_after)
    if not_after is not None and not_after <= utcnow():
        raise ValidationError("证书已过期，请先续期")
    return certificate


def _validate_panel_binding(
    db: Session,
    *,
    server_id: int,
    panel_id: int | None,
    reality_inbound_id: int | None,
    bind_reality: bool,
) -> VpsPanel | None:
    if not bind_reality:
        return None
    if panel_id is None or reality_inbound_id is None:
        raise ValidationError("绑定 Reality 时必须选择 3x-ui 面板和 Reality 入站")
    panel = db.get(VpsPanel, panel_id)
    if panel is None or panel.server_id != server_id:
        raise ValidationError("面板不属于所选服务器")
    if panel.kind != PANEL_KIND_XUI:
        raise ValidationError("当前自动绑定 Reality 仅支持 3x-ui 面板")
    if panel.status != VpsPanelStatus.installed.value:
        raise ValidationError("面板尚未安装完成")
    return panel


def start_deploy(
    db: Session,
    payload: CamouflageSiteLaunch,
) -> VpsOperation:
    server = vps_service.get_server(db, payload.server_id)
    certificate = _validate_certificate(
        db, payload.server_id, payload.certificate_id
    )
    panel = _validate_panel_binding(
        db,
        server_id=payload.server_id,
        panel_id=payload.panel_id,
        reality_inbound_id=payload.reality_inbound_id,
        bind_reality=payload.bind_reality,
    )
    if panel is not None and payload.local_port == panel.port:
        raise ValidationError("混淆网页端口不能与面板端口相同")

    site = db.scalar(
        select(VpsCamouflageSite).where(
            VpsCamouflageSite.certificate_id == certificate.id
        )
    )
    if site is not None and site.reality_bound:
        if (
            not payload.bind_reality
            or site.panel_id != payload.panel_id
            or site.reality_inbound_id != payload.reality_inbound_id
        ):
            raise ConflictError(
                "该站点已绑定 Reality；页面内不能解绑或更换入站，"
                "请先在 3x-ui 人工修改，再删除并重新部署混淆网页"
            )
    root_dir, config_path = canonical_paths(certificate.domain)
    if site is None:
        site = VpsCamouflageSite(
            server_id=server.id,
            certificate_id=certificate.id,
            domain=_normalize_domain(certificate.domain),
            local_port=payload.local_port,
            root_dir=root_dir,
            config_path=config_path,
            site_title=payload.site_title.strip(),
            site_description=payload.site_description.strip(),
            status=VpsCamouflageSiteStatus.pending.value,
            resolved_ips=[],
            verification={},
        )
        db.add(site)
    elif site.server_id != server.id:
        raise ConflictError("该证书已绑定到其他服务器的混淆网页")
    else:
        if site.status == VpsCamouflageSiteStatus.active.value:
            if site.local_port != payload.local_port:
                raise ConflictError("已上线站点不能直接改端口；请先删除后再部署")
        site.domain = _normalize_domain(certificate.domain)
        site.root_dir = root_dir
        site.config_path = config_path
        site.site_title = payload.site_title.strip()
        site.site_description = payload.site_description.strip()
        site.status = VpsCamouflageSiteStatus.pending.value

    site.panel_id = panel.id if panel is not None else None
    site.reality_inbound_id = (
        payload.reality_inbound_id if payload.bind_reality else None
    )
    site.reality_bound = False
    db.flush()

    running = db.scalar(
        select(VpsOperation).where(
            VpsOperation.server_id == server.id,
            VpsOperation.action.in_(
                ("camouflage_deploy", "camouflage_remove")
            ),
            VpsOperation.status == VpsOperationStatus.running.value,
        )
    )
    if running is not None:
        db.rollback()
        raise ConflictError("该服务器已有混淆网页任务正在执行")

    operation = VpsOperation(
        server_id=server.id,
        panel_id=site.panel_id,
        action="camouflage_deploy",
        status=VpsOperationStatus.running.value,
        params={
            "site_id": site.id,
            "certificate_id": certificate.id,
            "domain": site.domain,
            "local_port": site.local_port,
            "bind_reality": payload.bind_reality,
            "reality_inbound_id": site.reality_inbound_id,
        },
        steps=[],
        result={},
        started_at=utcnow(),
    )
    db.add(operation)
    db.commit()
    db.refresh(operation)

    site_id = site.id
    operation_id = operation.id
    bind_reality = payload.bind_reality
    jobs.submit(
        lambda: _run_deploy(operation_id, site_id, bind_reality=bind_reality)
    )
    return operation


def redeploy_site(
    db: Session,
    site: VpsCamouflageSite,
    payload: CamouflageSiteUpdate | None = None,
) -> VpsOperation:
    update = payload or CamouflageSiteUpdate()
    bind_reality = (
        update.bind_reality
        if update.bind_reality is not None
        else site.reality_bound or site.reality_inbound_id is not None
    )
    launch = CamouflageSiteLaunch(
        server_id=site.server_id,
        certificate_id=site.certificate_id,
        panel_id=update.panel_id if update.panel_id is not None else site.panel_id,
        reality_inbound_id=(
            update.reality_inbound_id
            if update.reality_inbound_id is not None
            else site.reality_inbound_id
        ),
        local_port=update.local_port or site.local_port,
        site_title=update.site_title or site.site_title,
        site_description=update.site_description or site.site_description,
        bind_reality=bind_reality,
    )
    return start_deploy(db, launch)


def _fail(
    db: Session,
    operation: VpsOperation,
    recorder: _StepRecorder,
    current: str,
    message: str,
    started: float,
    *,
    site: VpsCamouflageSite | None = None,
) -> None:
    try:
        recorder.finish(current, message, "failed")
    except Exception:  # noqa: BLE001
        logger.exception("写入混淆网页失败步骤时出错")
    if site is not None:
        site.status = VpsCamouflageSiteStatus.failed.value
        site.last_error = message[:1000]
    operation.status = VpsOperationStatus.failed.value
    operation.error = message[:1000]
    operation.finished_at = utcnow()
    operation.duration_ms = int((time.monotonic() - started) * 1000)
    db.commit()


def _script_params(site: VpsCamouflageSite, certificate: VpsCertificate) -> dict[str, str]:
    return {
        "DOMAIN": site.domain,
        "LOCAL_PORT": str(site.local_port),
        "CERT_PATH": certificate.cert_path,
        "KEY_PATH": certificate.key_path,
        "ROOT_DIR": site.root_dir,
        "CONFIG_PATH": site.config_path,
        "SITE_TITLE": site.site_title,
        "SITE_DESCRIPTION": site.site_description,
    }


def _apply_reality_binding(
    session: SshSession,
    *,
    site: VpsCamouflageSite,
    panel: VpsPanel,
) -> dict[str, Any]:
    if panel.kind != PANEL_KIND_XUI:
        raise ValidationError("当前自动绑定 Reality 仅支持 3x-ui 面板")
    if site.reality_inbound_id is None:
        raise ValidationError("缺少 Reality 入站 ID")
    client = XuiPanelClient(
        session,
        port=panel.port,
        base_path=panel.web_base_path,
        scheme=panel.scheme,
        username=panel.username,
        password=panel.password or "",
        host_header=panel.domain,
    )
    try:
        client.login()
        inbound = client.get_inbound(site.reality_inbound_id)
        if inbound is None:
            raise ValidationError("所选 Reality 入站不存在")
        if inbound.protocol.lower() != "vless":
            raise ValidationError("所选入站不是 VLESS")
        stream = copy.deepcopy(inbound.stream_settings)
        if str(stream.get("security") or "").lower() != "reality":
            raise ValidationError("所选入站不是 REALITY 安全类型")
        reality = stream.get("realitySettings")
        if not isinstance(reality, dict):
            reality = {}
            stream["realitySettings"] = reality
        target = f"127.0.0.1:{site.local_port}"
        reality["target"] = target
        # 兼容旧版 3x-ui/Xray 的 dest 字段；两者写入同一目标不会产生歧义。
        reality["dest"] = target
        reality["xver"] = 0
        reality["serverNames"] = [site.domain]
        options = reality.get("settings")
        if not isinstance(options, dict):
            options = {}
            reality["settings"] = options
        options["serverName"] = site.domain

        body = build_inbound_payload(
            protocol=inbound.protocol,
            port=inbound.port,
            remark=inbound.remark,
            listen=inbound.listen,
            settings=inbound.settings,
            stream_settings=stream,
            sniffing=inbound.sniffing,
            enable=inbound.enabled,
            inbound_id=inbound.id,
        )
        for key in ("expiryTime", "tag", "total", "up", "down", "allocate"):
            if inbound.raw.get(key) not in (None, ""):
                body[key] = inbound.raw[key]
        client.update_inbound(inbound.id, body)
        return {
            "ok": True,
            "inbound_id": inbound.id,
            "panel_id": panel.id,
            "target": target,
            "server_names": [site.domain],
        }
    finally:
        client.close()


def _run_deploy(
    operation_id: int,
    site_id: int,
    *,
    bind_reality: bool,
) -> None:
    db = get_session_factory()()
    started = time.monotonic()
    operation = db.get(VpsOperation, operation_id)
    site = db.get(VpsCamouflageSite, site_id)
    if operation is None or site is None:
        db.close()
        return
    server = db.get(VpsServer, site.server_id)
    certificate = db.get(VpsCertificate, site.certificate_id)
    if server is None or certificate is None:
        _fail(
            db,
            operation,
            _StepRecorder(db, operation),
            "prepare",
            "服务器或证书记录不存在",
            started,
            site=site,
        )
        db.close()
        return

    recorder = _StepRecorder(db, operation)
    current = "connect"
    session: SshSession | None = None
    bind_error: str | None = None
    try:
        recorder.start("connect", "建立 SSH 连接并读取项目证书")
        session = vps_service.open_server_session(server)
        scanned = read_certificate_file(
            session,
            certificate.cert_path,
            certificate.key_path,
            domain_hint=certificate.domain,
        )
        if _normalize_domain(scanned.domain) != site.domain:
            raise ValidationError("项目证书域名与混淆网页域名不一致")
        certificate.fingerprint = scanned.fingerprint or certificate.fingerprint
        certificate.not_after = scanned.not_after or certificate.not_after
        certificate.status = vps_service.certificate_status_for(certificate.not_after)
        certificate.last_checked_at = utcnow()
        db.commit()
        recorder.finish("connect", f"证书指纹 {scanned.fingerprint[:16]}…")

        current = "web"
        recorder.start("web", "安装并配置 Nginx 本地 HTTPS 网站")
        params = _script_params(site, certificate)
        params["ACTION"] = "deploy"
        params["HTML_B64"] = base64.b64encode(
            render_site_html(
                site.site_title, site.site_description, site.domain
            ).encode("utf-8")
        ).decode("ascii")
        data = run_script(
            session,
            "manage_camouflage",
            params,
            timeout=900.0,
        ).data
        site.status = VpsCamouflageSiteStatus.active.value
        site.certificate_fingerprint = (
            data.get("served_fingerprint") or scanned.fingerprint
        )
        site.response_status = int(data.get("local_status") or 0) or None
        site.response_sha256 = data.get("body_sha256") or None
        site.public_ip = data.get("public_ip") or None
        site.resolved_ips = [
            item for item in (data.get("resolved_ips") or "").split(",") if item
        ]
        site.last_verified_at = utcnow()
        site.last_error = None
        db.commit()
        recorder.finish(
            "web",
            f"本机 HTTPS {data.get('local_status') or '未知'}，"
            f"正文 {data.get('body_bytes') or 0} 字节",
        )

        if bind_reality:
            panel = db.get(VpsPanel, site.panel_id) if site.panel_id else None
            current = "reality"
            recorder.start("reality", "把 Reality SNI 与回落目标指向本机网站")
            try:
                if panel is None:
                    raise ValidationError("缺少已登记的面板")
                binding = _apply_reality_binding(
                    session, site=site, panel=panel
                )
                site.reality_bound = True
                site.last_error = None
                db.commit()
                recorder.finish(
                    "reality",
                    f"入站 {binding['inbound_id']} → {binding['target']}",
                )
                current = "sync_nodes"
                recorder.start("sync_nodes", "同步面板节点中的 Reality SNI")
                try:
                    result = vps_service.sync_panel_nodes(db, panel)
                    recorder.finish(
                        "sync_nodes",
                        f"更新 {result['updated']} 个，新增 {result['added']} 个",
                    )
                except Exception as exc:  # noqa: BLE001
                    bind_error = f"Reality 已绑定，但节点同步失败：{str(exc)[:300]}"
                    recorder.finish("sync_nodes", bind_error, "failed")
            except Exception as exc:  # noqa: BLE001
                bind_error = f"Reality 绑定失败：{str(exc)[:500]}"
                site.reality_bound = False
                site.last_error = bind_error
                db.commit()
                recorder.finish("reality", bind_error, "failed")
        else:
            site.reality_bound = False
            db.commit()

        current = "verify"
        recorder.start("verify", "验证本机证书、网页与公网回落")
        verification = verify_camouflage_site(
            db, site, session=session, persist=True
        )
        if verification.local_https_status != 200:
            raise ServiceError(
                f"本机 HTTPS 验证失败（HTTP {verification.local_https_status or 0}）"
            )
        recorder.finish(
            "verify",
            "全部关键检查通过" if verification.ok else "站点已运行；存在未通过检查",
        )

        operation.result = {
            "site_id": site.id,
            "domain": site.domain,
            "local_port": site.local_port,
            "reality_bound": site.reality_bound,
            "verification": verification.model_dump(mode="json"),
        }
        if bind_error:
            operation.status = VpsOperationStatus.failed.value
            operation.error = bind_error[:1000]
        else:
            operation.status = VpsOperationStatus.succeeded.value
            operation.error = None
        operation.finished_at = utcnow()
        operation.duration_ms = int((time.monotonic() - started) * 1000)
        db.commit()
    except ServiceError as exc:
        db.rollback()
        _fail(
            db,
            operation,
            recorder,
            current,
            exc.message,
            started,
            site=site,
        )
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        logger.exception("混淆网页部署异常（operation=%s）", operation_id)
        _fail(
            db,
            operation,
            recorder,
            current,
            f"未预期的错误：{str(exc)[:500]}",
            started,
            site=site,
        )
    finally:
        if session is not None:
            session.close()
        db.close()


def start_remove(db: Session, site: VpsCamouflageSite) -> VpsOperation:
    running = db.scalar(
        select(VpsOperation).where(
            VpsOperation.server_id == site.server_id,
            VpsOperation.action.in_(("camouflage_deploy", "camouflage_remove")),
            VpsOperation.status == VpsOperationStatus.running.value,
        )
    )
    if running is not None:
        raise ConflictError("该服务器已有混淆网页任务正在执行")
    operation = VpsOperation(
        server_id=site.server_id,
        panel_id=site.panel_id,
        action="camouflage_remove",
        status=VpsOperationStatus.running.value,
        params={
            "site_id": site.id,
            "domain": site.domain,
            "local_port": site.local_port,
        },
        steps=[],
        result={},
        started_at=utcnow(),
    )
    db.add(operation)
    db.commit()
    db.refresh(operation)
    operation_id = operation.id
    site_id = site.id
    jobs.submit(lambda: _run_remove(operation_id, site_id))
    return operation


def _run_remove(operation_id: int, site_id: int) -> None:
    db = get_session_factory()()
    started = time.monotonic()
    operation = db.get(VpsOperation, operation_id)
    site = db.get(VpsCamouflageSite, site_id)
    if operation is None or site is None:
        db.close()
        return
    server = db.get(VpsServer, site.server_id)
    certificate = db.get(VpsCertificate, site.certificate_id)
    if server is None or certificate is None:
        db.delete(site)
        operation.status = VpsOperationStatus.succeeded.value
        operation.finished_at = utcnow()
        db.commit()
        db.close()
        return
    recorder = _StepRecorder(db, operation)
    session: SshSession | None = None
    current = "remove"
    try:
        recorder.start("remove", "移除 Nginx 混淆网页配置")
        session = vps_service.open_server_session(server)
        params = _script_params(site, certificate)
        params["ACTION"] = "remove"
        run_script(session, "manage_camouflage", params, timeout=300.0)
        db.delete(site)
        db.commit()
        recorder.finish("remove", "本机网站配置已移除，网页文件保留在备份目录之外")
        operation.status = VpsOperationStatus.succeeded.value
        operation.result = {
            "site_id": site_id,
            "domain": operation.params.get("domain"),
        }
        operation.finished_at = utcnow()
        operation.duration_ms = int((time.monotonic() - started) * 1000)
        db.commit()
    except ServiceError as exc:
        db.rollback()
        _fail(
            db,
            operation,
            recorder,
            current,
            exc.message,
            started,
            site=site,
        )
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        logger.exception("移除混淆网页异常（operation=%s）", operation_id)
        _fail(
            db,
            operation,
            recorder,
            current,
            f"未预期的错误：{str(exc)[:500]}",
            started,
            site=site,
        )
    finally:
        if session is not None:
            session.close()
        db.close()


def normalize_fingerprint(value: str | None) -> str:
    return (value or "").replace(":", "").strip().lower()


def _public_https_probe(
    domain: str, port: int = 443, timeout: float = 8.0
) -> dict[str, Any]:
    context = ssl.create_default_context()
    request = (
        f"GET / HTTP/1.1\r\nHost: {domain}\r\n"
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 Chrome/131.0 Safari/537.36\r\n"
        "Accept: text/html,application/xhtml+xml\r\n"
        "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    try:
        with socket.create_connection((domain, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=domain) as tls:
                der = tls.getpeercert(binary_form=True) or b""
                fingerprint = hashlib.sha256(der).hexdigest()
                tls.sendall(request)
                response = bytearray()
                while len(response) < 256 * 1024:
                    chunk = tls.recv(32768)
                    if not chunk:
                        break
                    response.extend(chunk)
        header, _, body = bytes(response).partition(b"\r\n\r\n")
        first_line = header.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
        parts = first_line.split()
        status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None
        return {
            "ok": True,
            "status": status,
            "fingerprint": fingerprint,
            "body_bytes": len(body),
            "detail": None,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "status": None,
            "fingerprint": None,
            "body_bytes": 0,
            "detail": f"{type(exc).__name__}: {str(exc)[:160]}",
        }


def _inspect_reality(
    session: SshSession,
    db: Session,
    site: VpsCamouflageSite,
) -> dict[str, Any]:
    if not site.reality_bound or site.reality_inbound_id is None or site.panel_id is None:
        return {
            "configured": False,
            "ok": False,
            "skipped": True,
            "detail": "未绑定 Reality 入站",
        }
    panel = db.get(VpsPanel, site.panel_id)
    if panel is None:
        return {
            "configured": False,
            "ok": False,
            "detail": "面板记录不存在",
        }
    client = XuiPanelClient(
        session,
        port=panel.port,
        base_path=panel.web_base_path,
        scheme=panel.scheme,
        username=panel.username,
        password=panel.password or "",
        host_header=panel.domain,
    )
    try:
        client.login()
        inbound = client.get_inbound(site.reality_inbound_id)
        if inbound is None:
            return {
                "configured": False,
                "ok": False,
                "detail": "Reality 入站不存在",
            }
        stream = inbound.stream_settings
        reality = stream.get("realitySettings")
        if not isinstance(reality, dict) or str(stream.get("security")).lower() != "reality":
            return {
                "configured": False,
                "ok": False,
                "detail": "入站不是 REALITY",
            }
        target = str(reality.get("target") or reality.get("dest") or "")
        names = reality.get("serverNames")
        name_list = [str(item) for item in names] if isinstance(names, list) else []
        options = reality.get("settings")
        option_name = str(options.get("serverName") or "") if isinstance(options, dict) else ""
        expected_targets = {
            f"127.0.0.1:{site.local_port}",
            f"localhost:{site.local_port}",
            f"[::1]:{site.local_port}",
        }
        sni_ok = site.domain in name_list or option_name == site.domain
        target_ok = target in expected_targets
        return {
            "configured": True,
            "ok": target_ok and sni_ok and inbound.enabled,
            "inbound_id": inbound.id,
            "port": inbound.port,
            "target": target,
            "server_names": name_list,
            "server_name_option": option_name,
            "enabled": inbound.enabled,
            "target_ok": target_ok,
            "sni_ok": sni_ok,
            "detail": (
                "回落目标与 SNI 均匹配"
                if target_ok and sni_ok and inbound.enabled
                else "回落目标、SNI 或入站启用状态不匹配"
            ),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "configured": False,
            "ok": False,
            "detail": f"{type(exc).__name__}: {str(exc)[:200]}",
        }
    finally:
        client.close()


def verify_camouflage_site(
    db: Session,
    site: VpsCamouflageSite,
    *,
    session: SshSession | None = None,
    persist: bool = True,
) -> CamouflageVerificationRead:
    server = db.get(VpsServer, site.server_id)
    certificate = db.get(VpsCertificate, site.certificate_id)
    if server is None or certificate is None:
        raise NotFoundError("服务器或证书记录不存在")
    own_session = session is None
    if own_session:
        session = vps_service.open_server_session(server)
    checks: list[CamouflageCheck] = []
    public_probe: dict[str, Any] = {
        "ok": False,
        "status": None,
        "fingerprint": None,
        "detail": "未执行",
    }
    reality: dict[str, Any] = {}
    try:
        params = _script_params(site, certificate)
        params["ACTION"] = "verify"
        data = run_script(session, "manage_camouflage", params, timeout=180.0).data
        public_ip = data.get("public_ip") or None
        resolved_ips = [
            item for item in (data.get("resolved_ips") or "").split(",") if item
        ]
        served_fingerprint = data.get("served_fingerprint") or None
        file_fingerprint = (
            data.get("file_fingerprint") or certificate.fingerprint or None
        )
        expected_fingerprint = normalize_fingerprint(
            certificate.fingerprint or file_fingerprint
        )
        actual_fingerprint = normalize_fingerprint(served_fingerprint)
        config_cert_ok = (
            data.get("cert_path") == certificate.cert_path
            and data.get("key_path") == certificate.key_path
        )
        local_status = int(data.get("local_status") or 0)
        nginx_active = data.get("nginx_active") == "1"
        fingerprint_ok = bool(
            expected_fingerprint
            and actual_fingerprint
            and expected_fingerprint == actual_fingerprint
        )
        local_ok = (
            local_status == 200
            and int(data.get("body_bytes") or 0) > 0
            and config_cert_ok
            and fingerprint_ok
        )
        checks.extend(
            [
                CamouflageCheck(
                    key="certificate",
                    label="项目统一证书",
                    ok=certificate.provider != "external"
                    and certificate.auto_renew
                    and config_cert_ok,
                    detail=(
                        f"{certificate.cert_path}；自动续期已启用"
                        if certificate.auto_renew
                        else "自动续期未启用"
                    ),
                    fatal=True,
                ),
                CamouflageCheck(
                    key="nginx",
                    label="本机 HTTPS 服务",
                    ok=nginx_active,
                    detail="Nginx 正在运行" if nginx_active else "Nginx 未运行",
                    fatal=True,
                ),
                CamouflageCheck(
                    key="local_https",
                    label="本机证书与网页",
                    ok=local_ok,
                    detail=(
                        f"HTTP {local_status}，"
                        f"{data.get('body_bytes') or 0} 字节，证书指纹匹配"
                        if local_ok
                        else f"HTTP {local_status}；证书或正文校验未通过"
                    ),
                    fatal=True,
                ),
            ]
        )
        dns_ok = bool(
            public_ip and resolved_ips and public_ip in resolved_ips
        )
        checks.append(
            CamouflageCheck(
                key="dns",
                label="域名与服务器出口地址",
                ok=dns_ok,
                detail=(
                    f"{site.domain} → {', '.join(resolved_ips)}；"
                    f"服务器出口 {public_ip}"
                    if public_ip
                    else "未能读取服务器公网出口地址"
                ),
                fatal=site.reality_bound,
            )
        )

        reality = _inspect_reality(session, db, site)
        if site.reality_bound:
            checks.append(
                CamouflageCheck(
                    key="reality",
                    label="Reality 入站回落",
                    ok=bool(reality.get("ok")),
                    detail=str(reality.get("detail") or "未配置"),
                    fatal=True,
                )
            )

        if site.reality_bound:
            public_port = int(reality.get("port") or 443)
            public_probe = _public_https_probe(site.domain, public_port)
            public_fp = normalize_fingerprint(public_probe.get("fingerprint"))
            public_ok = bool(
                public_probe.get("status") == 200
                and expected_fingerprint
                and public_fp == expected_fingerprint
            )
            checks.append(
                CamouflageCheck(
                    key="public_https",
                    label="公网 HTTPS 回落实测",
                    ok=public_ok,
                    detail=(
                        f"HTTP {public_probe.get('status')}（端口 {public_port}），证书指纹匹配"
                        if public_ok
                        else (
                            f"HTTP {public_probe.get('status') or '无响应'}；"
                            f"{public_probe.get('detail') or '证书指纹不匹配'}"
                        )
                    ),
                    fatal=True,
                )
            )
        else:
            public_probe = {
                "ok": False,
                "status": None,
                "fingerprint": None,
                "detail": "未绑定 Reality，不能通过公网 443 回落",
            }

        checked_at = utcnow()
        overall_ok = all(item.ok for item in checks if item.fatal)
        result = CamouflageVerificationRead(
            site_id=site.id,
            domain=site.domain,
            checked_at=checked_at,
            ok=overall_ok,
            checks=checks,
            local_https_status=local_status,
            public_https_status=public_probe.get("status"),
            public_ip=public_ip,
            resolved_ips=resolved_ips,
            certificate_fingerprint=expected_fingerprint or None,
            served_fingerprint=served_fingerprint,
            reality=reality,
        )
        if persist:
            site.response_status = local_status or None
            site.response_sha256 = data.get("body_sha256") or None
            site.certificate_fingerprint = served_fingerprint or certificate.fingerprint
            site.public_ip = public_ip
            site.resolved_ips = resolved_ips
            site.last_verified_at = checked_at
            site.verification = result.model_dump(mode="json")
            failed = next(
                (item for item in checks if item.fatal and not item.ok),
                None,
            )
            site.last_error = failed.detail if failed is not None else None
            db.commit()
        return result
    except (PanelApiError, ServiceError):
        raise
    finally:
        if own_session:
            session.close()


def sync_certificate_sites(
    db: Session,
    certificate: VpsCertificate,
    *,
    session: SshSession,
) -> dict[str, Any]:
    """证书续期或重签后，让所有引用该证书的 Nginx 站点重新加载。"""

    sites = list(
        db.scalars(
            select(VpsCamouflageSite).where(
                VpsCamouflageSite.certificate_id == certificate.id
            )
        ).all()
    )
    results: list[dict[str, Any]] = []
    warnings: list[str] = []
    for site in sites:
        try:
            params = _script_params(site, certificate)
            params["ACTION"] = "sync"
            data = run_script(
                session, "manage_camouflage", params, timeout=180.0
            ).data
            site.status = VpsCamouflageSiteStatus.active.value
            site.certificate_fingerprint = (
                data.get("served_fingerprint") or certificate.fingerprint
            )
            site.response_status = int(data.get("local_status") or 0) or None
            site.response_sha256 = data.get("body_sha256") or None
            site.last_verified_at = utcnow()
            site.last_error = None
            results.append(
                {
                    "site_id": site.id,
                    "domain": site.domain,
                    "ok": True,
                    "local_status": site.response_status,
                }
            )
        except Exception as exc:  # noqa: BLE001 - 单站失败不阻断证书主流程
            detail = str(exc)[:300]
            site.status = VpsCamouflageSiteStatus.failed.value
            site.last_error = f"证书续期后重载失败：{detail}"
            warnings.append(f"{site.domain}：{detail}")
            results.append(
                {
                    "site_id": site.id,
                    "domain": site.domain,
                    "ok": False,
                    "error": detail,
                }
            )
    db.commit()
    return {"sites": results, "warnings": warnings}
