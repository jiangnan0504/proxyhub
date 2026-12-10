"""3x-ui 面板客户端协议测试（本地 HTTP 替身，不访问真实面板）。"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from app.services.vps.xui import XuiPanelClient


class _PanelHandler(BaseHTTPRequestHandler):
    login_csrf_header: str | None = None
    login_cookie_header: str | None = None
    login_requested_with: str | None = None
    csrf_header: str | None = None
    cookie_header: str | None = None
    add_body: bytes | None = None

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

    def _send_html(self, body: str, *, cookie: str | None = None) -> None:
        body_bytes = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body_bytes)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body_bytes)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler 约定
        if self.path.endswith("/csrf-token"):
            self._send_json({"success": True, "obj": "csrf-test-token"})
            return
        if self.path.endswith("/"):
            self._send_html(
                '<html><head><meta name="csrf-token" content="csrf-login-token"></head></html>',
                cookie="3x-ui=bootstrap-session; Path=/; HttpOnly",
            )
            return
        self._send_json({"success": True, "obj": []})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        if self.path.endswith("/login"):
            _PanelHandler.login_csrf_header = self.headers.get("X-CSRF-Token")
            _PanelHandler.login_cookie_header = self.headers.get("Cookie")
            _PanelHandler.login_requested_with = self.headers.get("X-Requested-With")
            if _PanelHandler.login_csrf_header != "csrf-login-token":
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._send_json(
                {"success": True, "msg": "ok"},
                cookie="3x-ui=session-test; Path=/; HttpOnly",
            )
            return
        _PanelHandler.csrf_header = self.headers.get("X-CSRF-Token")
        _PanelHandler.cookie_header = self.headers.get("Cookie")
        _PanelHandler.add_body = body if length else None
        self._send_json({"success": True, "obj": None})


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


def test_panel_client_bootstraps_csrf_login_and_uses_session_for_writes() -> None:
    server = HTTPServer(("127.0.0.1", 0), _PanelHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = XuiPanelClient(
            _Session(server.server_port),
            port=2053,
            base_path="/panel",
            scheme="http",
            username="admin",
            password="secret",
        )
        try:
            client.login()
            client.add_inbound({"remark": "test"})
        finally:
            client.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert _PanelHandler.login_csrf_header == "csrf-login-token"
    assert _PanelHandler.login_requested_with == "XMLHttpRequest"
    assert _PanelHandler.login_cookie_header == "3x-ui=bootstrap-session"
    assert _PanelHandler.csrf_header == "csrf-test-token"
    assert _PanelHandler.cookie_header == "3x-ui=session-test"
    assert json.loads(_PanelHandler.add_body or b"{}") == {"remark": "test"}
