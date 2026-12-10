"""首次部署向导的编排服务。

安装脚本只负责启动容器。本服务把管理员、Cloudflare、本机 SSH、3x-ui、
证书、节点和 Mihomo 订阅串成一条可恢复的引导链路，供前端七步页面调用。
"""

from __future__ import annotations

import json
import logging
import re
import secrets
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.app_meta import AppMeta
from app.models.node import Node
from app.models.vps import (
    PANEL_KIND_XUI,
    VpsCertificate,
    VpsOperation,
    VpsOperationStatus,
    VpsPanel,
    VpsPanelStatus,
    VpsServer,
    VpsServerStatus,
)
from app.schemas.vps import (
    InboundGenerateRequest,
    InstallRequest,
    VpsServerCreate,
    VpsServerUpdate,
)
from app.services import admin_auth_service, config_generation_service, config_store
from app.services import cloudflare_service
from app.services.errors import ServiceError, ValidationError
from app.services.vps import installer, service as vps_service

logger = logging.getLogger(__name__)

STATE_KEY = "onboarding_state_v1"
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)
_PREFIX_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}[A-Za-z0-9])?$")
_INITIAL_CADDYFILE = """{
    admin 0.0.0.0:2019
    auto_https off
}

:8080 {
    encode zstd gzip
    reverse_proxy frontend:80
}
"""


def load_state(db: Session) -> dict[str, Any]:
    row = db.get(AppMeta, STATE_KEY)
    if row is None:
        return {}
    try:
        payload = json.loads(row.value)
    except (TypeError, ValueError):
        logger.warning("首次引导状态不是合法 JSON，已忽略")
        return {}
    return payload if isinstance(payload, dict) else {}


def save_state(db: Session, state: dict[str, Any]) -> dict[str, Any]:
    cleaned = dict(state)
    value = json.dumps(cleaned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    row = db.get(AppMeta, STATE_KEY)
    if row is None:
        db.add(AppMeta(key=STATE_KEY, value=value))
    else:
        row.value = value
    db.commit()
    return cleaned


def _bool(value: Any) -> bool:
    return value is True or str(value).strip().lower() in {"1", "true", "yes", "on"}


def _access_url(settings: Settings, state: dict[str, Any]) -> str:
    ip = (settings.public_ip or state.get("public_ip") or "").strip()
    if not ip:
        return f"http://127.0.0.1:{settings.onboarding_http_port}"
    host = f"[{ip}]" if ":" in ip and not ip.startswith("[") else ip
    return f"http://{host}:{settings.onboarding_http_port}"


def _https_url(state: dict[str, Any]) -> str | None:
    domain = str(state.get("hub_domain") or "").strip().lower()
    if state.get("https_enabled") and domain:
        return f"https://{domain}"
    return None


def _latest_panel(db: Session, server_id: int | None) -> VpsPanel | None:
    if server_id is None:
        return None
    return db.scalar(
        select(VpsPanel)
        .where(
            VpsPanel.server_id == server_id,
            VpsPanel.kind == PANEL_KIND_XUI,
            VpsPanel.status == VpsPanelStatus.installed.value,
        )
        .order_by(VpsPanel.id.desc())
    )


def _gateway_certificate(
    db: Session, state: dict[str, Any], server_id: int | None
) -> VpsCertificate | None:
    domain = str(state.get("hub_domain") or "").strip().lower()
    if not domain or server_id is None:
        return None
    return db.scalar(
        select(VpsCertificate)
        .where(
            VpsCertificate.server_id == server_id,
            VpsCertificate.domain == domain,
            VpsCertificate.status.in_(["active", "expiring"]),
        )
        .order_by(VpsCertificate.id.desc())
    )


def _panel_node(db: Session, panel_id: int | None) -> Node | None:
    if panel_id is None:
        return None
    return db.scalar(
        select(Node)
        .where(Node.panel_id == panel_id, Node.sync_state != "missing")
        .order_by(Node.id.desc())
    )


def build_status(db: Session, settings: Settings) -> dict[str, Any]:
    state = load_state(db)
    admin = admin_auth_service.get_admin(db)
    connection = cloudflare_service.get_connection(db)
    server_id = int(state["server_id"]) if str(state.get("server_id") or "").isdigit() else None
    server = db.get(VpsServer, server_id) if server_id is not None else None
    panel = _latest_panel(db, server_id)
    if panel is not None and state.get("panel_id") != panel.id:
        state["panel_id"] = panel.id
        save_state(db, state)
    certificate = _gateway_certificate(db, state, server_id)
    if certificate is not None and state.get("certificate_id") != certificate.id:
        state["certificate_id"] = certificate.id
        save_state(db, state)
    node = _panel_node(db, panel.id if panel else None)
    if node is not None and state.get("node_id") != node.id:
        state["node_id"] = node.id
        save_state(db, state)

    stored = config_store.read_current(settings)
    domain_complete = bool(state.get("zone_name") and state.get("hub_domain"))
    dns_complete = bool(state.get("dns_ready") and state.get("dns_records"))
    cloudflare_complete = bool(
        connection is not None
        and connection.api_token
        and connection.verified_at
        and connection.zone_id
        and dns_complete
    )
    server_complete = bool(server and server.status == VpsServerStatus.online.value)
    panel_complete = panel is not None
    node_complete = certificate is not None and node is not None
    https_enabled = bool(state.get("https_enabled") and _https_url(state))
    final_complete = bool(
        https_enabled
        and stored.exists
        and stored.node_count > 0
        and state.get("subscription_url")
    )

    step_defs = [
        (
            "admin",
            "创建管理员",
            "设置登录后台使用的用户名和密码。",
            admin is not None,
            "管理员已创建" if admin is not None else "首次创建后自动登录",
        ),
        (
            "domain",
            "填写域名",
            "填写 Cloudflare 中已有的主域名，系统会生成管理域名。",
            domain_complete,
            str(state.get("hub_domain") or "") or "例如：example.com",
        ),
        (
            "cloudflare",
            "连接 Cloudflare",
            "粘贴 API Token，系统自动解析 Zone 并创建 DNS-only A 记录。",
            cloudflare_complete,
            (
                f"已验证 {connection.zone_name}，DNS 已创建"
                if cloudflare_complete and connection
                else (connection.last_error if connection and connection.last_error else None)
            ),
        ),
        (
            "server",
            "准备当前服务器",
            "输入当前 VPS 的 SSH 用户名和密码，系统会加密保存并测试连接。",
            server_complete,
            (
                f"SSH 已连通：{server.host}"
                if server_complete and server
                else (server.last_error if server and server.last_error else "等待填写 SSH 凭据")
            ),
        ),
        (
            "panel",
            "安装 3x-ui",
            "自动生成面板密码，以仅限 SSH 隧道的安全模式安装。",
            panel_complete,
            "面板已就绪" if panel_complete else "点击后自动安装，通常需要 1～3 分钟",
        ),
        (
            "node",
            "签发证书并生成节点",
            "自动申请管理域名证书，并创建 VLESS Reality 节点。",
            node_complete,
            (
                f"证书和节点均已就绪{f'，节点端口 {node.port}' if node else ''}"
                if node_complete
                else (
                    f"证书已就绪，等待生成节点"
                    if certificate is not None
                    else "等待自动配置"
                )
            ),
        ),
        (
            "finish",
            "启用 HTTPS 并导入 Clash Verge",
            "切换到管理域名 HTTPS，生成 Mihomo 订阅和 Clash Verge 导入按钮。",
            final_complete,
            "配置完成，可以导入 Clash Verge" if final_complete else "完成前六步后自动启用",
        ),
    ]
    first_pending = next(
        (index + 1 for index, item in enumerate(step_defs) if not item[3]), 8
    )
    steps: list[dict[str, Any]] = []
    for index, (key, title, description, complete, detail) in enumerate(step_defs, start=1):
        if complete:
            step_state = "complete"
        elif index == first_pending:
            step_state = "current"
        else:
            step_state = "pending"
        steps.append(
            {
                "id": index,
                "key": key,
                "title": title,
                "description": description,
                "state": step_state,
                "detail": detail,
            }
        )
    return {
        "completed": final_complete,
        "next_step": 8 if final_complete else first_pending,
        "zone_name": state.get("zone_name"),
        "hub_domain": state.get("hub_domain"),
        "public_ip": settings.public_ip or state.get("public_ip"),
        "access_url": _access_url(settings, state),
        "https_url": _https_url(state),
        "steps": steps,
        "server_id": server_id,
        "panel_id": panel.id if panel else None,
        "certificate_id": certificate.id if certificate else None,
        "node_id": node.id if node else None,
        "install_operation_id": state.get("install_operation_id"),
        "certificate_operation_id": state.get("certificate_operation_id"),
        "subscription_url": state.get("subscription_url"),
        "clash_url": state.get("clash_url"),
    }


def build_bootstrap(db: Session, settings: Settings) -> dict[str, Any]:
    state = load_state(db)
    admin = admin_auth_service.get_admin(db)
    return {
        "registration_required": admin is None,
        "registration_requires_bootstrap_password": bool(
            admin is None and settings.auth_enabled
        ),
        "completed": _bool(state.get("completed")),
        "https_enabled": _bool(state.get("https_enabled")),
        "https_url": _https_url(state),
        "access_url": _access_url(settings, state),
    }


def configure_domains(
    db: Session, settings: Settings, *, zone_name: str, hub_prefix: str
) -> dict[str, Any]:
    zone = cloudflare_service.normalize_zone_name(zone_name)
    if not _DOMAIN_RE.fullmatch(zone):
        raise ValidationError("主域名格式不正确，请填写例如 example.com")
    prefix = (hub_prefix or "hub").strip().lower().strip(".")
    if not _PREFIX_RE.fullmatch(prefix):
        raise ValidationError("管理域名前缀只能包含字母、数字和连字符")
    hub_domain = f"{prefix}.{zone}"
    if not _DOMAIN_RE.fullmatch(hub_domain):
        raise ValidationError("生成的管理域名格式不正确")
    state = load_state(db)
    state.update(
        {
            "zone_name": zone,
            "hub_domain": hub_domain,
            "hub_prefix": prefix,
            "public_ip": settings.public_ip or state.get("public_ip"),
            "dns_ready": False,
            "dns_records": [],
            "https_enabled": False,
        }
    )
    save_state(db, state)
    return {
        "zone_name": zone,
        "hub_domain": hub_domain,
        "status": build_status(db, settings),
    }


def _patch_or_create_a_record(
    settings: Settings,
    *,
    token: str,
    zone_id: str,
    name: str,
    content: str,
) -> str:
    client = cloudflare_service.CloudflareClient(
        settings.cloudflare_api_base, settings.cloudflare_api_timeout
    )
    quoted_zone = urllib.parse.quote(zone_id, safe="")
    existing = client.request(
        "GET",
        f"/zones/{quoted_zone}/dns_records",
        token,
        params={"type": "A", "name": name, "per_page": 100},
    )
    rows = [
        item
        for item in (existing.get("result") or [])
        if isinstance(item, dict) and str(item.get("name", "")).lower() == name.lower()
    ]
    body = {
        "type": "A",
        "name": name,
        "content": content,
        "ttl": 600,
        "proxied": False,
        "comment": "Managed by ProxyHub onboarding",
    }
    if rows:
        record_id = str(rows[0].get("id") or "")
        if not record_id:
            raise ValidationError("Cloudflare 返回的 A 记录缺少 ID")
        client.request(
            "PATCH",
            f"/zones/{quoted_zone}/dns_records/{urllib.parse.quote(record_id, safe='')}",
            token,
            body=body,
        )
    else:
        client.request("POST", f"/zones/{quoted_zone}/dns_records", token, body=body)
    return f"{name} -> {content}（DNS only）"


def connect_cloudflare(
    db: Session, settings: Settings, *, api_token: str
) -> dict[str, Any]:
    state = load_state(db)
    zone = str(state.get("zone_name") or "").strip()
    domain = str(state.get("hub_domain") or "").strip()
    public_ip = str(settings.public_ip or state.get("public_ip") or "").strip()
    if not zone or not domain:
        raise ValidationError("请先填写域名")
    if not public_ip:
        raise ValidationError("安装环境尚未记录公网 IP，请重新运行安装脚本")
    connection = cloudflare_service.save_token(db, token=api_token, zone_name=zone)
    client = cloudflare_service.CloudflareClient(
        settings.cloudflare_api_base, settings.cloudflare_api_timeout
    )
    connection = cloudflare_service.verify_connection(db, connection, client, settings)
    if not connection.zone_id:
        raise ValidationError("Cloudflare 未返回 Zone ID")
    record = _patch_or_create_a_record(
        settings,
        token=connection.api_token or "",
        zone_id=connection.zone_id,
        name=domain,
        content=public_ip,
    )
    state.update(
        {
            "dns_ready": True,
            "dns_records": [record],
            "zone_name": connection.zone_name,
            "public_ip": public_ip,
        }
    )
    save_state(db, state)
    return {
        "zone_name": connection.zone_name,
        "records": [record],
        "status": build_status(db, settings),
    }


def register_local_server(
    db: Session,
    settings: Settings,
    *,
    username: str,
    password: str,
    port: int,
    host: str | None = None,
) -> dict[str, Any]:
    state = load_state(db)
    public_ip = str(settings.public_ip or state.get("public_ip") or "").strip()
    if not public_ip:
        raise ValidationError("安装环境尚未记录公网 IP，请重新运行安装脚本")
    ssh_host = (host or settings.local_ssh_host).strip()
    if not ssh_host:
        raise ValidationError("SSH 地址不能为空")
    server_id = state.get("server_id")
    server = db.get(VpsServer, int(server_id)) if str(server_id or "").isdigit() else None
    if server is None:
        server = db.scalar(
            select(VpsServer).where(
                (VpsServer.host == ssh_host) | (VpsServer.name == "local-vps")
            )
        )
    if server is None:
        server = vps_service.create_server(
            db,
            VpsServerCreate(
                name="local-vps",
                host=ssh_host,
                node_host=public_ip,
                ssh_port=port,
                ssh_user=username,
                auth_method="password",
                password=password,
                remark="ProxyHub 一键安装自动登记",
            ),
        )
    else:
        server = vps_service.update_server(
            db,
            server,
            VpsServerUpdate(
                host=ssh_host,
                node_host=public_ip,
                ssh_port=port,
                ssh_user=username,
                auth_method="password",
                password=password,
                remark="ProxyHub 一键安装自动登记",
            ),
        )
    state["server_id"] = server.id
    state["public_ip"] = public_ip
    save_state(db, state)
    try:
        checked = vps_service.check_server(db, server)
        detail = "当前服务器 SSH 连通"
        if checked.error:
            detail = checked.error
    except Exception as exc:  # noqa: BLE001 - 返回可读错误供引导页展示
        db.rollback()
        detail = str(exc)[:300]
    db.refresh(server)
    return {
        "server_id": server.id,
        "status": server.status,
        "detail": detail,
        "onboarding": build_status(db, settings),
    }


def install_panel(db: Session, settings: Settings) -> dict[str, Any]:
    state = load_state(db)
    server = vps_service.get_server(db, int(state.get("server_id") or 0))
    panel = _latest_panel(db, server.id)
    if panel is not None:
        return {
            "operation_id": int(state.get("install_operation_id") or 0),
            "action": "install",
            "status": VpsOperationStatus.succeeded.value,
            "error": None,
            "result": {"panel_id": panel.id},
            "steps": [],
            "onboarding": build_status(db, settings),
        }
    running = db.scalar(
        select(VpsOperation)
        .where(
            VpsOperation.server_id == server.id,
            VpsOperation.action == "install",
            VpsOperation.status == VpsOperationStatus.running.value,
        )
        .order_by(VpsOperation.id.desc())
    )
    if running is None:
        candidates = [2053, 2054, *[secrets.randbelow(40000) + 10000 for _ in range(4)]]
        panel_port = None
        last_checks = []
        for candidate in candidates:
            try:
                checked = vps_service.preflight(
                    db,
                    server,
                    domain=None,
                    panel_port=candidate,
                    panel_kind=PANEL_KIND_XUI,
                )
            except Exception as exc:  # noqa: BLE001 - 转为引导页可读错误
                raise ValidationError(f"服务器预检失败：{str(exc)[:300]}") from exc
            if checked.ready:
                panel_port = candidate
                break
            last_checks = checked.checks
        if panel_port is None:
            details = "；".join(
                f"{item.label}：{item.detail or '未通过'}"
                for item in last_checks
                if item.fatal and not item.ok
            )
            raise ValidationError(details or "服务器未通过 3x-ui 安装预检")
        running = installer.start_install(
            db,
            server,
            InstallRequest(
                panel_kind=PANEL_KIND_XUI,
                domain=None,
                email=None,
                panel_port=panel_port,
                panel_username="admin",
                panel_password=secrets.token_urlsafe(24),
                issue_certificate=False,
                access_mode="tunnel",
            ),
        )
        state["install_operation_id"] = running.id
        save_state(db, state)
    return {
        "operation_id": running.id,
        "action": running.action,
        "status": running.status,
        "error": running.error,
        "result": running.result or {},
        "steps": running.steps or [],
        "onboarding": build_status(db, settings),
    }


def issue_certificate(db: Session, settings: Settings) -> dict[str, Any]:
    state = load_state(db)
    server = vps_service.get_server(db, int(state.get("server_id") or 0))
    domain = str(state.get("hub_domain") or "").strip()
    if not domain:
        raise ValidationError("请先填写域名")
    certificate = _gateway_certificate(db, state, server.id)
    if certificate is not None:
        return {
            "operation_id": int(state.get("certificate_operation_id") or 0),
            "action": "issue_cert",
            "status": VpsOperationStatus.succeeded.value,
            "error": None,
            "result": {"certificate_id": certificate.id, "domain": domain},
            "steps": [],
            "onboarding": build_status(db, settings),
        }
    candidates = db.scalars(
        select(VpsOperation)
        .where(
            VpsOperation.server_id == server.id,
            VpsOperation.action == "issue_cert",
            VpsOperation.status == VpsOperationStatus.running.value,
        )
        .order_by(VpsOperation.id.desc())
    ).all()
    running = next(
        (
            row
            for row in candidates
            if str((row.params or {}).get("domain") or "").lower() == domain.lower()
        ),
        None,
    )
    if running is None:
        running = installer.start_issue(
            db,
            server,
            domain=domain,
            email=None,
            staging=False,
            bind=False,
        )
        state["certificate_operation_id"] = running.id
        save_state(db, state)
    return {
        "operation_id": running.id,
        "action": running.action,
        "status": running.status,
        "error": running.error,
        "result": running.result or {},
        "steps": running.steps or [],
        "onboarding": build_status(db, settings),
    }


def generate_node(db: Session, settings: Settings) -> dict[str, Any]:
    state = load_state(db)
    server = vps_service.get_server(db, int(state.get("server_id") or 0))
    panel = _latest_panel(db, server.id)
    if panel is None:
        raise ValidationError("3x-ui 尚未安装完成")
    result = vps_service.generate_inbound_node(
        db,
        panel,
        InboundGenerateRequest(
            preset="vless-reality",
            prompt=None,
            remark="ProxyHub 自动创建",
            port=None,
            sni=None,
            import_to_nodes=True,
        ),
    )
    port = int(result.get("port") or 0)
    if 1 <= port <= 65535:
        session = None
        try:
            session = vps_service.open_server_session(server)
            session.run(
                "if command -v ufw >/dev/null 2>&1 && ufw status | grep -q active; "
                f"then ufw allow {port}/tcp >/dev/null 2>&1 || true; fi; "
                "if command -v firewall-cmd >/dev/null 2>&1 && "
                "systemctl is-active --quiet firewalld; then "
                f"firewall-cmd --permanent --add-port={port}/tcp >/dev/null 2>&1 || true; "
                "firewall-cmd --reload >/dev/null 2>&1 || true; fi",
                timeout=30,
            )
        except Exception as exc:  # noqa: BLE001 - 防火墙失败不撤销已创建节点
            logger.warning("自动放行节点端口失败：%s", type(exc).__name__)
        finally:
            if session is not None:
                session.close()
    node = _panel_node(db, panel.id)
    if node is not None:
        state["node_id"] = node.id
        save_state(db, state)
    return {
        "inbound_id": int(result.get("inbound_id") or 0),
        "protocol": str(result.get("protocol") or "vless"),
        "port": port,
        "share_links": list(result.get("share_links") or []),
        "notes": list(result.get("notes") or []),
        "onboarding": build_status(db, settings),
    }


def _container_cert_path(cert_path: str, settings: Settings) -> str:
    source = Path(cert_path)
    host_root = Path("/etc/proxyhub/certs")
    try:
        relative = source.relative_to(host_root)
    except ValueError as exc:
        raise ValidationError("证书路径不在统一证书目录中") from exc
    return str(Path(settings.gateway_certs_dir) / relative)


def build_gateway_caddyfile(domain: str, cert_path: str, key_path: str) -> str:
    return f"""{{ 
    admin 0.0.0.0:2019
    auto_https off
}}

:8080 {{
    redir https://{domain}{{uri}} permanent
}}

:80 {{
    @proxyhub host {domain}
    redir @proxyhub https://{domain}{{uri}} permanent
}}

https://{domain} {{
    tls {cert_path} {key_path}
    encode zstd gzip
    reverse_proxy frontend:80
}}
"""


def _load_gateway_config(settings: Settings, caddyfile: str) -> None:
    base = (settings.gateway_admin_url or "").strip().rstrip("/")
    if not base:
        raise ValidationError("当前部署没有启用 HTTPS 网关，请重新运行 install.sh")
    request = urllib.request.Request(
        f"{base}/load",
        data=caddyfile.encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "text/caddyfile",
            "Cache-Control": "must-revalidate",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            if response.status != 200:
                raise ValidationError(f"HTTPS 网关返回 HTTP {response.status}")
    except urllib.error.HTTPError as exc:
        detail = exc.read(600).decode("utf-8", "replace")
        raise ValidationError(f"HTTPS 网关配置失败：{detail[:300]}") from exc
    except urllib.error.URLError as exc:
        raise ValidationError(f"无法连接 HTTPS 网关：{exc.reason}") from exc


def _write_gateway_config(settings: Settings, caddyfile: str) -> str | None:
    target_value = (settings.gateway_config_file or "").strip()
    if not target_value:
        return None
    target = Path(target_value)
    previous = target.read_text(encoding="utf-8") if target.is_file() else None
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(f"{target.name}.tmp")
    temporary.write_text(caddyfile, encoding="utf-8")
    temporary.replace(target)
    return previous


def _restore_gateway_config(
    settings: Settings, caddyfile: str, previous: str | None
) -> None:
    if previous is not None:
        _write_gateway_config(settings, previous)
    try:
        _load_gateway_config(settings, previous or caddyfile)
    except Exception:  # noqa: BLE001 - 回滚失败不再覆盖原始错误
        logger.exception("HTTPS 网关回滚失败")


def _verify_gateway(settings: Settings, domain: str) -> tuple[bool, str]:
    base = (settings.gateway_admin_url or "").strip()
    if not base:
        return False, "未配置网关"
    parsed = urllib.parse.urlsplit(base)
    host = parsed.hostname or "gateway"
    context = ssl._create_unverified_context()  # noqa: S323 - 仅验证本机网关可达
    for _ in range(8):
        raw = None
        tls = None
        try:
            raw = socket.create_connection((host, 443), timeout=5)
            tls = context.wrap_socket(raw, server_hostname=domain)
            tls.sendall(
                (
                    "GET /api/health HTTP/1.1\r\n"
                    f"Host: {domain}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
            )
            status_line = tls.recv(128).split(b"\r\n", 1)[0]
            if b" 200 " in status_line:
                return True, "HTTPS 已验证"
        except Exception:  # noqa: BLE001 - 重试后统一返回可读错误
            pass
        finally:
            if tls is not None:
                tls.close()
            elif raw is not None:
                raw.close()
        time.sleep(1)
    return False, "网关已加载，但 HTTPS 健康检查未通过"


def enable_https(db: Session, settings: Settings) -> tuple[str, bool, str]:
    state = load_state(db)
    server = vps_service.get_server(db, int(state.get("server_id") or 0))
    certificate = _gateway_certificate(db, state, server.id)
    domain = str(state.get("hub_domain") or "")
    if certificate is None:
        raise ValidationError("管理域名证书尚未签发完成")
    cert = _container_cert_path(certificate.cert_path, settings)
    key = _container_cert_path(certificate.key_path, settings)
    caddyfile = build_gateway_caddyfile(domain, cert, key)
    previous = _write_gateway_config(settings, caddyfile)
    try:
        _load_gateway_config(settings, caddyfile)
    except Exception:
        _restore_gateway_config(
            settings,
            caddyfile,
            previous or _INITIAL_CADDYFILE,
        )
        raise
    verified, detail = _verify_gateway(settings, domain)
    if not verified:
        _restore_gateway_config(
            settings,
            caddyfile,
            previous or _INITIAL_CADDYFILE,
        )
        raise ValidationError(detail)
    state["https_enabled"] = True
    state["https_url"] = f"https://{domain}"
    save_state(db, state)
    return f"https://{domain}", True, detail


def finish(db: Session, settings: Settings) -> dict[str, Any]:
    state = load_state(db)
    if not state.get("https_enabled"):
        enable_https(db, settings)
        state = load_state(db)
    saved = config_generation_service.generate_and_save(db, settings)
    if saved.node_count < 1:
        raise ValidationError("当前没有可写入 Mihomo 的节点，请返回上一步重新生成")
    token = config_store.get_output_token(db, settings)
    https_url = str(state.get("https_url") or _https_url(state) or _access_url(settings, state))
    subscription_url = f"{https_url}{config_store.subscription_path(token)}"
    clash_url = "clash://install-config?url=" + urllib.parse.quote(subscription_url, safe="")
    state.update(
        {
            "completed": True,
            "subscription_url": subscription_url,
            "clash_url": clash_url,
        }
    )
    save_state(db, state)
    return {
        "node_count": saved.node_count,
        "https_url": https_url,
        "subscription_url": subscription_url,
        "clash_url": clash_url,
        "onboarding": build_status(db, settings),
    }


def refresh_gateway_for_certificate(
    db: Session, certificate: VpsCertificate, settings: Settings
) -> dict[str, Any] | None:
    state = load_state(db)
    if not state.get("https_enabled"):
        return None
    if str(state.get("hub_domain") or "").lower() != certificate.domain.lower():
        return None
    try:
        url, verified, detail = enable_https(db, settings)
        return {"ok": verified, "url": url, "detail": detail}
    except ServiceError as exc:
        logger.warning("证书更新后刷新 HTTPS 网关失败：%s", exc.message)
        return {"ok": False, "detail": exc.message}
    except Exception as exc:  # noqa: BLE001 - 不覆盖证书同步主流程
        logger.exception("证书更新后刷新 HTTPS 网关异常")
        return {"ok": False, "detail": str(exc)[:300]}
