"""S-UI 面板客户端协议测试（本地 HTTP 替身，不访问真实面板）。"""

from __future__ import annotations

import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from app.services.vps.sui import SuiPanelClient


class _SuiHandler(BaseHTTPRequestHandler):
    login_path: str | None = None
    login_form: dict[str, list[str]] | None = None
    login_requested_with: str | None = None
    inbound_cookie: str | None = None
    save_form: dict[str, list[str]] | None = None
    save_forms: list[dict[str, list[str]]] = []

    def log_message(self, *_args) -> None:  # noqa: ANN002 - 静默测试日志
        return

    def _send_json(self, payload: dict, *, cookie: str | None = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler 约定
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        form = urllib.parse.parse_qs(body.decode("utf-8"))
        if self.path == "/app/api/login":
            _SuiHandler.login_path = self.path
            _SuiHandler.login_form = form
            _SuiHandler.login_requested_with = self.headers.get("X-Requested-With")
            self._send_json(
                {"success": True, "msg": "", "obj": None},
                cookie="sui=session-test; Path=/; HttpOnly",
            )
            return
        if self.path == "/app/api/save":
            _SuiHandler.save_form = form
            _SuiHandler.save_forms.append(form)
            self._send_json({"success": True, "msg": "", "obj": {"settings": {}}})
            return
        self._send_json({"success": False, "msg": "unexpected path", "obj": None})

    def do_GET(self) -> None:  # noqa: N802
        _SuiHandler.inbound_cookie = self.headers.get("Cookie")
        if self.path.startswith("/app/api/inbounds"):
            self._send_json(
                {
                    "success": True,
                    "msg": "",
                    "obj": {
                        "inbounds": [
                            {
                                "id": 1,
                                "type": "vless",
                                "tag": "edge",
                                "listen": "::",
                                "listen_port": 443,
                                "enable": True,
                                "users": [{"name": "alice"}],
                            }
                        ]
                    },
                }
            )
            return
        if self.path == "/app/api/clients":
            self._send_json(
                {
                    "success": True,
                    "msg": "",
                    "obj": {
                        "clients": [
                            {
                                "id": 11,
                                "name": "alice",
                                "remark": "alice-remark",
                                "enable": True,
                                "inbounds": [1],
                            }
                        ]
                    },
                }
            )
            return
        if self.path == "/app/api/clients?id=11":
            self._send_json(
                {
                    "success": True,
                    "msg": "",
                    "obj": {
                        "clients": [
                            {
                                "id": 11,
                                "name": "alice",
                                "remark": "alice-remark",
                                "enable": True,
                                "inbounds": [1],
                                "links": [
                                    {
                                        "remark": "edge",
                                        "type": "local",
                                        "uri": "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls#edge",
                                    }
                                ],
                            }
                        ]
                    },
                }
            )
            return
        if self.path == "/app/api/tls":
            self._send_json(
                {
                    "success": True,
                    "msg": "",
                    "obj": {
                        "tls": [
                            {
                                "id": 7,
                                "name": "edge-tls",
                                "server": {
                                    "enabled": True,
                                    "server_name": "edge.example.com",
                                    "certificate_path": "/etc/s-ui/fullchain.pem",
                                    "key_path": "/etc/s-ui/privkey.pem",
                                },
                                "client": {"enabled": True},
                            }
                        ]
                    },
                }
            )
            return
        self._send_json({"success": False, "msg": "unexpected path", "obj": None})


class _Tunnel:
    def __init__(self, port: int) -> None:
        self.port = port

    def close(self) -> None:
        return


class _Session:
    def __init__(self, port: int) -> None:
        self.port = port

    def open_tunnel(self, _host: str, _port: int) -> _Tunnel:
        return _Tunnel(self.port)


def test_sui_client_uses_web_path_login_and_reads_generated_links() -> None:
    _SuiHandler.save_forms = []
    server = HTTPServer(("127.0.0.1", 0), _SuiHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = SuiPanelClient(
            _Session(server.server_port),
            port=2095,
            base_path="/app",
            scheme="http",
            username="admin",
            password="secret",
        )
        try:
            client.login()
            inbounds = client.list_inbounds()
            links = client.list_inbound_links(1)
            client.update_settings({"webListen": "127.0.0.1"})
            tls_entries = client.list_tls()
            client.create_tls({"name": "new-tls", "server": {}, "client": {}})
            client.create_client({"name": "new-client", "inbounds": [], "links": []})
            client.create_inbound({"tag": "new-inbound"}, client_ids=[11, 12])
            client.delete_inbound("new-inbound")
        finally:
            client.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert _SuiHandler.login_path == "/app/api/login"
    assert _SuiHandler.login_form == {"user": ["admin"], "pass": ["secret"]}
    assert _SuiHandler.login_requested_with == "XMLHttpRequest"
    assert _SuiHandler.inbound_cookie == "sui=session-test"
    assert len(inbounds) == 1
    assert inbounds[0].remark == "edge"
    assert inbounds[0].protocol == "vless"
    assert len(links) == 1
    assert links[0].client_name == "alice"
    assert links[0].uri == "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls#edge"
    assert _SuiHandler.save_form is not None
    assert _SuiHandler.save_forms[0]["object"] == ["settings"]
    assert _SuiHandler.save_forms[0]["action"] == ["edit"]
    assert json.loads(_SuiHandler.save_forms[0]["data"][0]) == {"webListen": "127.0.0.1"}
    assert len(tls_entries) == 1
    assert tls_entries[0].id == 7
    assert tls_entries[0].server["server_name"] == "edge.example.com"
    assert [form["object"][0] for form in _SuiHandler.save_forms] == [
        "settings",
        "tls",
        "clients",
        "inbounds",
        "inbounds",
    ]
    assert _SuiHandler.save_forms[3]["initUsers"] == ["11,12"]
    assert json.loads(_SuiHandler.save_forms[3]["data"][0]) == {"tag": "new-inbound"}
    assert json.loads(_SuiHandler.save_forms[4]["data"][0]) == "new-inbound"
