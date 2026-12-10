"""证书管理与同步逻辑测试（不访问真实服务器）。"""

from __future__ import annotations

from datetime import timedelta

import pytest

from app.models.mixins import utcnow
from app.models.vps import VpsCertificate, VpsPanel, VpsServer


def _create_server(session, name: str = "cert-vps") -> VpsServer:
    server = VpsServer(
        name=name,
        host="203.0.113.20",
        ssh_port=22,
        ssh_user="root",
        auth_method="password",
        password="secret",
    )
    session.add(server)
    session.commit()
    session.refresh(server)
    return server


def _create_certificate(session, server: VpsServer) -> VpsCertificate:
    certificate = VpsCertificate(
        server_id=server.id,
        domain="panel.example.com",
        purpose="shared",
        mode="dns-01",
        provider="cloudflare",
        cert_path="/etc/proxyhub/certs/panel.example.com/fullchain.pem",
        key_path="/etc/proxyhub/certs/panel.example.com/privkey.pem",
        issuer="Let's Encrypt",
        not_after=utcnow() + timedelta(days=60),
        fingerprint="aabbccdd",
        status="active",
        auto_renew=True,
    )
    session.add(certificate)
    session.commit()
    session.refresh(certificate)
    return certificate


@pytest.mark.parametrize("protocol", ["hysteria", "hysteria2"])
def test_apply_certificate_to_stream_updates_paths_and_pin(protocol: str) -> None:
    from app.services.vps.certificate_manager import apply_certificate_to_stream

    stream = {
        "security": "tls",
        "tlsSettings": {
            "certificates": [
                {
                    "certificateFile": "/old/fullchain.pem",
                    "keyFile": "/old/privkey.pem",
                    "ocspStapling": 3600,
                }
            ],
            "settings": {"pinnedPeerCertSha256": ["old-pin"]},
        },
    }
    updated, changed = apply_certificate_to_stream(
        stream,
        cert_path="/etc/proxyhub/certs/panel.example.com/fullchain.pem",
        key_path="/etc/proxyhub/certs/panel.example.com/privkey.pem",
        fingerprint="AABB:CCDD",
        protocol=protocol,
    )
    assert changed is True
    entry = updated["tlsSettings"]["certificates"][0]
    assert entry["certificateFile"].endswith("/fullchain.pem")
    assert entry["keyFile"].endswith("/privkey.pem")
    assert entry["ocspStapling"] == 3600
    assert updated["tlsSettings"]["settings"]["pinnedPeerCertSha256"] == ["aabbccdd"]


def test_sync_hysteria2_pins_accepts_xui_hysteria_protocol(session) -> None:
    from app.models.node import Node
    from app.services.vps.certificate_manager import _sync_hysteria2_pins
    from app.services.vps.xui import XuiInbound

    server = _create_server(session)
    certificate = _create_certificate(session, server)
    panel = VpsPanel(
        server_id=server.id,
        port=2053,
        web_base_path="/panel",
        access_mode="public",
        domain="panel.example.com",
        status="installed",
    )
    session.add(panel)
    session.commit()
    session.refresh(panel)

    node = Node(
        name="Hysteria2 节点",
        protocol="hysteria2",
        server=server.host,
        port=30014,
        params={"password": "hy2-secret"},
        enabled=True,
        origin="panel",
        manual_override=False,
        fingerprint="f" * 64,
    )
    session.add(node)
    session.commit()
    session.refresh(node)

    inbound = XuiInbound({"id": 7, "protocol": "hysteria", "port": 30014})
    updated, warnings = _sync_hysteria2_pins(
        session, certificate, panel, server, [inbound]
    )

    assert warnings == []
    assert [item["node_id"] for item in updated] == [node.id]
    session.commit()
    session.refresh(node)
    assert node.params["pin_sha256"] == "aabbccdd"


def test_should_bind_panel_only_for_public_matching_domain() -> None:
    from app.services.vps.certificate_manager import should_bind_panel

    certificate = VpsCertificate(
        server_id=1,
        domain="panel.example.com",
        cert_path="/cert.pem",
        key_path="/key.pem",
    )
    public_panel = VpsPanel(
        server_id=1,
        port=2053,
        web_base_path="/panel",
        access_mode="public",
        domain="panel.example.com",
        status="installed",
    )
    tunnel_panel = VpsPanel(
        server_id=1,
        port=2053,
        web_base_path="/panel",
        access_mode="tunnel",
        domain="panel.example.com",
        status="installed",
    )
    other_panel = VpsPanel(
        server_id=1,
        port=2053,
        web_base_path="/panel",
        access_mode="public",
        domain="other.example.com",
        status="installed",
    )
    assert should_bind_panel(certificate, public_panel) is True
    assert should_bind_panel(certificate, tunnel_panel) is False
    assert should_bind_panel(certificate, other_panel) is False


def test_certificate_list_and_summary(client, session) -> None:
    server = _create_server(session)
    certificate = _create_certificate(session, server)

    response = client.get("/api/certificates")
    assert response.status_code == 200, response.text
    rows = response.json()
    assert len(rows) == 1
    assert rows[0]["domain"] == certificate.domain
    assert rows[0]["server_name"] == server.name

    summary = client.get("/api/certificates/summary")
    assert summary.status_code == 200
    body = summary.json()
    assert body["total"] == 1
    assert body["active"] == 1
    assert body["managed"] == 1


def test_certificate_detail_skips_bindings_when_disabled(client, session) -> None:
    server = _create_server(session)
    certificate = _create_certificate(session, server)

    response = client.get(f"/api/certificates/{certificate.id}?include_bindings=false")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["certificate"]["domain"] == certificate.domain
    assert body["bindings"] is None


def test_certificate_auto_renew_toggle(client, session) -> None:
    server = _create_server(session)
    certificate = _create_certificate(session, server)

    response = client.patch(
        f"/api/certificates/{certificate.id}", json={"auto_renew": False}
    )
    assert response.status_code == 200, response.text
    assert response.json()["auto_renew"] is False

    session.expire_all()
    refreshed = session.get(VpsCertificate, certificate.id)
    assert refreshed is not None
    assert refreshed.auto_renew is False


def test_certificate_endpoints_require_authentication(anonymous_client) -> None:
    response = anonymous_client.get("/api/certificates")
    assert response.status_code in (401, 503)


def test_resolve_panel_prefers_certificate_domain(session) -> None:
    from app.services.vps.certificate_manager import resolve_panel

    server = _create_server(session)
    certificate = _create_certificate(session, server)
    first = VpsPanel(
        server_id=server.id,
        port=2053,
        web_base_path="/panel",
        access_mode="public",
        domain="other.example.com",
        status="installed",
    )
    second = VpsPanel(
        server_id=server.id,
        port=2096,
        web_base_path="/panel2",
        access_mode="public",
        domain="panel.example.com",
        status="installed",
    )
    session.add_all([first, second])
    session.commit()

    assert resolve_panel(session, certificate).id == second.id


def test_resolve_shared_certificate_prefers_panel_domain(session) -> None:
    from app.services.vps.certificate_manager import resolve_shared_certificate

    server = _create_server(session)
    certificate = _create_certificate(session, server)
    panel = VpsPanel(
        server_id=server.id,
        port=2053,
        web_base_path="/panel",
        access_mode="public",
        domain="panel.example.com",
        status="installed",
    )
    session.add(panel)
    session.commit()

    assert resolve_shared_certificate(session, panel).id == certificate.id


def test_external_certificate_cannot_be_synced(client, session) -> None:
    server = _create_server(session)
    certificate = _create_certificate(session, server)
    certificate.provider = "external"
    certificate.auto_renew = False
    session.commit()

    response = client.post(f"/api/certificates/{certificate.id}/sync")
    assert response.status_code == 409, response.text
