"""首次部署七步引导。"""

from __future__ import annotations

from types import SimpleNamespace

from app.services import onboarding_service


def test_onboarding_registers_admin_and_saves_domain(
    anonymous_client, admin_password: str
) -> None:
    bootstrap = anonymous_client.get("/api/onboarding/bootstrap")
    assert bootstrap.status_code == 200
    assert bootstrap.json()["registration_required"] is True

    registered = anonymous_client.post(
        "/api/auth/register",
        json={
            "username": "new-admin",
            "password": "new-admin-password",
            "bootstrap_password": admin_password,
        },
    )
    assert registered.status_code == 200, registered.text
    anonymous_client.headers["Authorization"] = f"Bearer {registered.json()['token']}"

    domains = anonymous_client.post(
        "/api/onboarding/domains",
        json={"zone_name": "example.com", "hub_prefix": "panel"},
    )
    assert domains.status_code == 200, domains.text
    payload = domains.json()
    assert payload["hub_domain"] == "panel.example.com"
    assert payload["status"]["next_step"] == 3
    assert payload["status"]["steps"][0]["state"] == "complete"
    assert payload["status"]["steps"][1]["state"] == "complete"
    assert payload["status"]["steps"][2]["state"] == "current"

    status = anonymous_client.get("/api/onboarding/status")
    assert status.status_code == 200
    assert status.json()["zone_name"] == "example.com"


def test_onboarding_requires_admin_for_status(anonymous_client) -> None:
    response = anonymous_client.get("/api/onboarding/status")
    assert response.status_code == 401


def test_gateway_caddyfile_switches_both_http_ports_to_https() -> None:
    text = onboarding_service.build_gateway_caddyfile(
        "panel.example.com",
        "/certs/panel.example.com/fullchain.pem",
        "/certs/panel.example.com/privkey.pem",
    )

    assert "auto_https off" in text
    assert ":8080" in text
    assert "redir https://panel.example.com{uri} permanent" in text
    assert "https://panel.example.com" in text
    assert "tls /certs/panel.example.com/fullchain.pem" in text
    assert "reverse_proxy frontend:80" in text


def test_onboarding_registers_current_server_with_password(
    client, session, settings, monkeypatch
) -> None:
    state = onboarding_service.load_state(session)
    state["public_ip"] = "203.0.113.10"
    onboarding_service.save_state(session, state)

    def fake_check(db, server):  # noqa: ANN001
        server.status = "online"
        server.last_error = None
        db.commit()
        return SimpleNamespace(status="online", error=None)

    monkeypatch.setattr(onboarding_service.vps_service, "check_server", fake_check)

    response = client.post(
        "/api/onboarding/server/local",
        json={
            "username": "ubuntu",
            "password": "ssh-password-for-test",
            "port": 2222,
        },
    )

    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["status"] == "online"

    from app.models.vps import VpsServer

    server = session.query(VpsServer).one()
    assert server.host == "host.docker.internal"
    assert server.node_host == "203.0.113.10"
    assert server.ssh_user == "ubuntu"
    assert server.ssh_port == 2222
    assert server.auth_method == "password"
    assert server.password == "ssh-password-for-test"
