"""Reality 混淆网页与统一证书同步测试。"""

from __future__ import annotations

import json
from datetime import timedelta
from types import SimpleNamespace

import pytest

from app.models.mixins import utcnow
from app.models.vps import (
    VpsCamouflageSite,
    VpsCertificate,
    VpsPanel,
    VpsServer,
)
from app.schemas.camouflage import CamouflageSiteLaunch


def _create_server(session, name: str = "camouflage-vps") -> VpsServer:
    server = VpsServer(
        name=name,
        host="203.0.113.40",
        ssh_port=22,
        ssh_user="root",
        auth_method="password",
        password="secret",
    )
    session.add(server)
    session.commit()
    session.refresh(server)
    return server


def _create_certificate(
    session,
    server: VpsServer,
    *,
    domain: str = "site.example.com",
    provider: str = "cloudflare",
    auto_renew: bool = True,
) -> VpsCertificate:
    certificate = VpsCertificate(
        server_id=server.id,
        domain=domain,
        purpose="shared",
        mode="dns-01",
        provider=provider,
        cert_path=f"/etc/proxyhub/certs/{domain}/fullchain.pem",
        key_path=f"/etc/proxyhub/certs/{domain}/privkey.pem",
        issuer="Let's Encrypt",
        not_after=utcnow() + timedelta(days=60),
        fingerprint="aabbccdd",
        status="active",
        auto_renew=auto_renew,
    )
    session.add(certificate)
    session.commit()
    session.refresh(certificate)
    return certificate


def _create_site(session, server: VpsServer, certificate: VpsCertificate) -> VpsCamouflageSite:
    site = VpsCamouflageSite(
        server_id=server.id,
        certificate_id=certificate.id,
        domain=certificate.domain,
        local_port=8443,
        root_dir=f"/var/www/proxyhub-camouflage/{certificate.domain}",
        config_path=(
            f"/etc/nginx/conf.d/proxyhub-camouflage-{certificate.domain}.conf"
        ),
        site_title="山间来信",
        site_description="记录阅读、行走与日常观察。",
        status="active",
        resolved_ips=[],
        verification={},
    )
    session.add(site)
    session.commit()
    session.refresh(site)
    return site


def test_camouflage_page_escapes_content_and_uses_project_https() -> None:
    from app.services.vps.camouflage import render_site_html

    page = render_site_html("<script>x</script>", "A & B", "site.example.com")
    assert "<script>x</script>" not in page
    assert "&lt;script&gt;x&lt;/script&gt;" in page
    assert "A &amp; B" in page
    assert "site.example.com" in page
    assert "HTTPS" in page


def test_camouflage_script_reuses_project_certificate_and_nginx() -> None:
    from app.services.vps.scripts import get_spec

    script = get_spec("manage_camouflage").content.decode("utf-8")
    assert "/etc/proxyhub/certs/$DOMAIN" in script
    assert "ssl_certificate ${CERT_PATH};" in script
    assert "ssl_certificate_key ${KEY_PATH};" in script
    assert "systemctl reload nginx" in script
    assert "/etc/nginx/sites-enabled/default" in script
    assert "/etc/nginx/sites-available/default" in script
    assert "semanage fcontext" in script
    assert "sync_openresty_mirror" in script
    assert "docker exec OpenResty nginx -s reload" in script
    assert "acme.sh" not in script
    assert "Caddy" not in script


def test_camouflage_endpoints_require_authentication(anonymous_client) -> None:
    assert anonymous_client.get("/api/camouflage/sites").status_code in (401, 503)


def test_external_certificate_is_rejected(client, session) -> None:
    server = _create_server(session)
    certificate = _create_certificate(
        session,
        server,
        provider="external",
        auto_renew=False,
    )
    response = client.post(
        "/api/camouflage/sites",
        json={
            "server_id": server.id,
            "certificate_id": certificate.id,
            "local_port": 8443,
            "site_title": "Site",
            "site_description": "Description",
            "bind_reality": False,
        },
    )
    assert response.status_code == 422, response.text
    assert "ProxyHub 自动续期" in response.text


def test_camouflage_list_reads_database_record(client, session) -> None:
    server = _create_server(session)
    certificate = _create_certificate(session, server)
    site = _create_site(session, server, certificate)

    response = client.get("/api/camouflage/sites")
    assert response.status_code == 200, response.text
    rows = response.json()
    assert rows[0]["id"] == site.id
    assert rows[0]["domain"] == certificate.domain
    assert rows[0]["certificate_auto_renew"] is True
    assert rows[0]["local_port"] == 8443


def test_auto_renew_cannot_be_disabled_for_camouflage(client, session) -> None:
    server = _create_server(session)
    certificate = _create_certificate(session, server)
    _create_site(session, server, certificate)

    response = client.patch(
        f"/api/certificates/{certificate.id}",
        json={"auto_renew": False},
    )
    assert response.status_code == 409, response.text
    assert "混淆网页" in response.text


def test_bound_reality_cannot_be_silently_removed_by_redeploy(session) -> None:
    from app.services.errors import ConflictError
    from app.services.vps import camouflage

    server = _create_server(session)
    certificate = _create_certificate(session, server)
    site = _create_site(session, server, certificate)
    panel = VpsPanel(
        server_id=server.id,
        kind="3x-ui",
        port=2053,
        web_base_path="/",
        access_mode="tunnel",
        username="admin",
        password="secret",
        status="installed",
    )
    session.add(panel)
    session.commit()
    session.refresh(panel)
    site.panel_id = panel.id
    site.reality_inbound_id = 9
    site.reality_bound = True
    session.commit()

    with pytest.raises(ConflictError, match="不能解绑"):
        camouflage.start_deploy(
            session,
            CamouflageSiteLaunch(
                server_id=server.id,
                certificate_id=certificate.id,
                local_port=8443,
                site_title="Site",
                site_description="Description",
                bind_reality=False,
            ),
        )


def test_node_generator_prefers_camouflage_domain() -> None:
    from app.services.deepseek_service import DeepSeekConfig
    from app.services.vps import node_generator

    result = node_generator.plan_inbound(
        deepseek=DeepSeekConfig(
            api_key=None,
            base_url="https://api.deepseek.com",
            model="deepseek-chat",
            timeout=30.0,
            source="environment",
            api_key_source="none",
        ),
        preset="vless-reality",
        prompt=None,
        remark="camouflage",
        port=443,
        sni=None,
        context=node_generator.GeneratorContext(
            used_ports=set(),
            used_remarks=set(),
            reality_default_sni="site.example.com",
            reality_target="127.0.0.1:8443",
        ),
    )
    reality = result.stream_settings["realitySettings"]
    assert reality["serverNames"] == ["site.example.com"]
    assert reality["target"] == "127.0.0.1:8443"
    assert reality["settings"]["serverName"] == "site.example.com"


def test_node_generator_rejects_big_brand_sni_when_camouflage_exists() -> None:
    from app.services.deepseek_service import DeepSeekConfig
    from app.services.errors import ValidationError
    from app.services.vps import node_generator

    with pytest.raises(ValidationError, match="必须使用该站点域名"):
        node_generator.plan_inbound(
            deepseek=DeepSeekConfig(
                api_key=None,
                base_url="https://api.deepseek.com",
                model="deepseek-chat",
                timeout=30.0,
                source="environment",
                api_key_source="none",
            ),
            preset="vless-reality",
            prompt=None,
            remark="camouflage",
            port=443,
            sni="www.apple.com",
            context=node_generator.GeneratorContext(
                reality_default_sni="site.example.com",
                reality_target="127.0.0.1:8443",
            ),
        )


def test_apply_reality_binding_updates_target_and_sni(monkeypatch, session) -> None:
    from app.services.vps import camouflage
    from app.services.vps.xui import XuiInbound

    server = _create_server(session)
    certificate = _create_certificate(session, server)
    site = _create_site(session, server, certificate)
    panel = VpsPanel(
        server_id=server.id,
        kind="3x-ui",
        port=2053,
        web_base_path="/",
        access_mode="tunnel",
        domain=None,
        username="admin",
        password="panel-secret",
        status="installed",
    )
    session.add(panel)
    session.commit()
    session.refresh(panel)
    site.panel_id = panel.id
    site.reality_inbound_id = 9
    session.commit()

    inbound = XuiInbound(
        {
            "id": 9,
            "remark": "reality",
            "protocol": "vless",
            "port": 443,
            "listen": "",
            "enable": True,
            "settings": {"clients": [{"id": "11111111-2222-4333-8444-555555555555"}]},
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "target": "www.apple.com:443",
                    "serverNames": ["www.apple.com"],
                    "settings": {"publicKey": "public", "serverName": "www.apple.com"},
                },
            },
            "sniffing": {},
        }
    )
    captured: dict[str, object] = {}

    class FakeClient:
        def __init__(self, *_args, **_kwargs) -> None:
            pass

        def login(self) -> bool:
            return True

        def get_inbound(self, inbound_id: int):
            assert inbound_id == 9
            return inbound

        def update_inbound(self, inbound_id: int, payload: dict) -> None:
            captured["id"] = inbound_id
            captured["payload"] = payload

        def close(self) -> None:
            return None

    monkeypatch.setattr(camouflage, "XuiPanelClient", FakeClient)
    result = camouflage._apply_reality_binding(SimpleNamespace(), site=site, panel=panel)
    assert result["target"] == "127.0.0.1:8443"
    payload = captured["payload"]
    assert isinstance(payload, dict)
    stream = json.loads(str(payload["streamSettings"]))
    reality = stream["realitySettings"]
    assert reality["target"] == "127.0.0.1:8443"
    assert reality["dest"] == "127.0.0.1:8443"
    assert reality["serverNames"] == [certificate.domain]
    assert reality["settings"]["serverName"] == certificate.domain


def test_verification_uses_remote_measured_values(monkeypatch, session) -> None:
    from app.services.vps import camouflage
    from app.services.vps.scripts import ScriptResult

    server = _create_server(session)
    certificate = _create_certificate(session, server)
    site = _create_site(session, server, certificate)
    site.reality_bound = False
    session.commit()

    monkeypatch.setattr(
        camouflage,
        "run_script",
        lambda *_args, **_kwargs: ScriptResult(
            data={
                "ok": "1",
                "cert_path": certificate.cert_path,
                "key_path": certificate.key_path,
                "nginx_active": "1",
                "local_status": "200",
                "local_ok": "1",
                "body_sha256": "b" * 64,
                "body_bytes": "128",
                "served_fingerprint": "AABBCCDD",
                "file_fingerprint": "AABBCCDD",
                "public_ip": "203.0.113.40",
                "resolved_ips": "203.0.113.40",
            },
            stdout="",
            stderr="",
        ),
    )
    result = camouflage.verify_camouflage_site(
        session, site, session=SimpleNamespace(), persist=True
    )
    assert result.local_https_status == 200
    assert result.public_ip == "203.0.113.40"
    assert result.resolved_ips == ["203.0.113.40"]
    assert result.ok is True
    assert all(check.ok for check in result.checks if check.fatal)
    assert site.last_verified_at is not None


def test_public_probe_uses_bound_reality_port(monkeypatch, session) -> None:
    from app.services.vps import camouflage
    from app.services.vps.scripts import ScriptResult

    server = _create_server(session)
    certificate = _create_certificate(session, server)
    site = _create_site(session, server, certificate)
    panel = VpsPanel(
        server_id=server.id,
        kind="3x-ui",
        port=2053,
        web_base_path="/",
        access_mode="tunnel",
        username="admin",
        password="secret",
        status="installed",
    )
    session.add(panel)
    session.commit()
    session.refresh(panel)
    site.panel_id = panel.id
    site.reality_inbound_id = 9
    site.reality_bound = True
    session.commit()

    monkeypatch.setattr(
        camouflage,
        "run_script",
        lambda *_args, **_kwargs: ScriptResult(
            data={
                "ok": "1",
                "cert_path": certificate.cert_path,
                "key_path": certificate.key_path,
                "nginx_active": "1",
                "local_status": "200",
                "local_ok": "1",
                "body_sha256": "e" * 64,
                "body_bytes": "128",
                "served_fingerprint": "AABBCCDD",
                "file_fingerprint": "AABBCCDD",
                "public_ip": "203.0.113.40",
                "resolved_ips": "203.0.113.40",
            },
            stdout="",
            stderr="",
        ),
    )
    monkeypatch.setattr(
        camouflage,
        "_inspect_reality",
        lambda *_args, **_kwargs: {
            "configured": True,
            "ok": True,
            "port": 24443,
            "detail": "匹配",
        },
    )
    calls: list[tuple[str, int]] = []
    monkeypatch.setattr(
        camouflage,
        "_public_https_probe",
        lambda domain, port=443: calls.append((domain, port))
        or {
            "ok": True,
            "status": 200,
            "fingerprint": "AABBCCDD",
            "detail": None,
        },
    )
    result = camouflage.verify_camouflage_site(
        session, site, session=SimpleNamespace(), persist=False
    )
    assert calls == [(certificate.domain, 24443)]
    assert result.public_https_status == 200
    assert result.ok is True


def test_certificate_sync_reloads_registered_camouflage_site(monkeypatch, session) -> None:
    from app.services.vps import camouflage
    from app.services.vps.scripts import ScriptResult

    server = _create_server(session)
    certificate = _create_certificate(session, server)
    site = _create_site(session, server, certificate)
    calls: list[str] = []

    def fake_run_script(_session, name: str, params: dict[str, str], **_kwargs):
        calls.append(name)
        assert params["ACTION"] == "sync"
        assert params["CERT_PATH"] == certificate.cert_path
        return ScriptResult(
            data={
                "ok": "1",
                "served_fingerprint": "AABBCCDD",
                "local_status": "200",
                "body_sha256": "c" * 64,
            },
            stdout="",
            stderr="",
        )

    monkeypatch.setattr(camouflage, "run_script", fake_run_script)
    result = camouflage.sync_certificate_sites(
        session, certificate, session=SimpleNamespace()
    )
    assert calls == ["manage_camouflage"]
    assert result["sites"][0]["site_id"] == site.id
    assert result["sites"][0]["ok"] is True
    assert site.response_status == 200


def test_certificate_manager_calls_camouflage_consumer(monkeypatch, session) -> None:
    from app.services.vps import camouflage, certificate_manager

    server = _create_server(session)
    certificate = _create_certificate(session, server)
    _create_site(session, server, certificate)
    called: list[int] = []

    def fake_sync(db, cert, *, session):  # noqa: ANN001, ANN202
        called.append(cert.id)
        return {
            "sites": [{"site_id": 1, "domain": cert.domain, "ok": True}],
            "warnings": [],
        }

    monkeypatch.setattr(camouflage, "sync_certificate_sites", fake_sync)
    monkeypatch.setattr(
        certificate_manager.config_generation_service,
        "generate_and_save",
        lambda *_args, **_kwargs: SimpleNamespace(
            path="C:/tmp/mihomo.yaml", node_count=0
        ),
    )

    result = certificate_manager.sync_certificate(
        session, certificate, session=SimpleNamespace()
    )
    assert called == [certificate.id]
    assert result["camouflage_sites"][0]["domain"] == certificate.domain


def test_deploy_operation_runs_to_completion_with_real_result_fields(
    monkeypatch, session
) -> None:
    from app.services.vps import camouflage, jobs
    from app.services.vps import service as vps_service
    from app.services.vps.scripts import ScriptResult

    server = _create_server(session)
    certificate = _create_certificate(session, server)
    monkeypatch.setattr(
        vps_service,
        "open_server_session",
        lambda _server: SimpleNamespace(close=lambda: None),
    )
    monkeypatch.setattr(
        camouflage,
        "read_certificate_file",
        lambda *_args, **_kwargs: SimpleNamespace(
            domain=certificate.domain,
            fingerprint="AABBCCDD",
            not_after=certificate.not_after,
        ),
    )
    monkeypatch.setattr(
        camouflage,
        "run_script",
        lambda *_args, **_kwargs: ScriptResult(
            data={
                "ok": "1",
                "cert_path": certificate.cert_path,
                "key_path": certificate.key_path,
                "nginx_active": "1",
                "local_status": "200",
                "local_ok": "1",
                "body_sha256": "d" * 64,
                "body_bytes": "4096",
                "served_fingerprint": "AABBCCDD",
                "file_fingerprint": "AABBCCDD",
                "public_ip": "203.0.113.40",
                "resolved_ips": "203.0.113.40",
            },
            stdout="",
            stderr="",
        ),
    )
    jobs.set_inline(True)
    try:
        accepted = camouflage.start_deploy(
            session,
            CamouflageSiteLaunch(
                server_id=server.id,
                certificate_id=certificate.id,
                local_port=8443,
                site_title="真实站点",
                site_description="只展示实测状态。",
                bind_reality=False,
            ),
        )
    finally:
        jobs.set_inline(False)

    session.expire_all()
    operation = session.get(type(accepted), accepted.id)
    assert operation is not None
    assert operation.status == "succeeded", operation.error
    site = session.query(VpsCamouflageSite).one()
    assert site.status == "active"
    assert site.response_status == 200
    assert site.public_ip == "203.0.113.40"
    assert site.last_verified_at is not None
