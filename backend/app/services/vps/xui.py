"""3x-ui 面板客户端。

始终通过 SSH 隧道访问 ``127.0.0.1:<面板端口>``：
* 面板不需要对公网暴露端口，ProxyHub 也不需要直连；
* 证书即使是自签名也不影响（隧道已经是加密通道），因此不校验证书链，
  但要通过登录接口验证凭据真实有效。

只使用 3x-ui 的 ``/panel/api/inbounds/*`` 接口，不依赖前端页面结构。
"""

from __future__ import annotations

import http.client
import json
import logging
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any

from app.services.vps.errors import PanelApiError
from app.services.vps.ssh import LocalTunnel, SshSession

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 20.0

_CSRF_META_RE = re.compile(
    r"<meta\s+name=[\"']csrf-token[\"']\s+content=[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)


def _normalize_base_path(value: str | None) -> str:
    path = (value or "/").strip()
    if not path.startswith("/"):
        path = "/" + path
    path = path.rstrip("/")
    return "" if path == "/" else path


def _json_field(value: Any, default: Any) -> Any:
    if value is None or value == "":
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


@dataclass
class XuiInbound:
    raw: dict[str, Any]

    @property
    def id(self) -> int:
        return int(self.raw.get("id") or 0)

    @property
    def protocol(self) -> str:
        return str(self.raw.get("protocol") or "")

    @property
    def port(self) -> int:
        return int(self.raw.get("port") or 0)

    @property
    def remark(self) -> str:
        return str(self.raw.get("remark") or "")

    @property
    def listen(self) -> str:
        return str(self.raw.get("listen") or "")

    @property
    def enabled(self) -> bool:
        return bool(self.raw.get("enable"))

    @property
    def settings(self) -> dict[str, Any]:
        return _json_field(self.raw.get("settings"), {})

    @property
    def stream_settings(self) -> dict[str, Any]:
        return _json_field(self.raw.get("streamSettings"), {})

    @property
    def sniffing(self) -> dict[str, Any]:
        return _json_field(self.raw.get("sniffing"), {})

    @property
    def client_count(self) -> int:
        clients = self.settings.get("clients")
        if isinstance(clients, list):
            return len(clients)
        stats = self.raw.get("clientStats")
        return len(stats) if isinstance(stats, list) else 0

    def to_read(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "remark": self.remark,
            "protocol": self.protocol,
            "port": self.port,
            "listen": self.listen,
            "enabled": self.enabled,
            "total": int(self.raw.get("total") or 0),
            "up": int(self.raw.get("up") or 0),
            "down": int(self.raw.get("down") or 0),
            "client_count": self.client_count,
            "expiry_time": int(self.raw.get("expiryTime") or 0),
            "tag": self.raw.get("tag"),
            "settings": self.settings,
            "stream_settings": self.stream_settings,
            "sniffing": self.sniffing,
        }


class XuiPanelClient:
    """一个面板连接（登录 + 调用接口），用完后调用 :meth:`close`。"""

    def __init__(
        self,
        session: SshSession,
        *,
        port: int,
        base_path: str = "/",
        scheme: str = "https",
        username: str,
        password: str,
        host_header: str | None = None,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self._session = session
        self._port = port
        self._base_path = _normalize_base_path(base_path)
        self._scheme = scheme if scheme in ("http", "https") else "https"
        self._username = username
        self._password = password
        self._host_header = host_header.strip() if host_header else None
        self._timeout = timeout
        self._tunnel: LocalTunnel | None = None
        self._cookie: str | None = None
        self._csrf_token: str | None = None

    # ---- 生命周期 -------------------------------------------------
    def close(self) -> None:
        if self._tunnel is not None:
            self._tunnel.close()
            self._tunnel = None

    def __enter__(self) -> "XuiPanelClient":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _ensure_tunnel(self) -> LocalTunnel:
        if self._tunnel is None:
            self._tunnel = self._session.open_tunnel("127.0.0.1", self._port)
        return self._tunnel

    def _merge_cookies(self, cookies: list[str]) -> None:
        jar: dict[str, str] = {}
        if self._cookie:
            for item in self._cookie.split("; "):
                name, separator, value = item.partition("=")
                if separator and name:
                    jar[name] = value
        for raw in cookies:
            name, separator, value = raw.split(";", 1)[0].partition("=")
            if not separator or not name:
                continue
            if value:
                jar[name] = value
            else:
                jar.pop(name, None)
        self._cookie = "; ".join(f"{name}={value}" for name, value in jar.items()) or None

    # ---- HTTP ----------------------------------------------------
    def _request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        form: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any] | None, list[str]]:
        tunnel = self._ensure_tunnel()
        if self._scheme == "https":
            import ssl

            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                "127.0.0.1",
                tunnel.port,
                timeout=self._timeout,
                context=ssl._create_unverified_context(),  # noqa: S323 - 隧道内自签名证书
            )
        else:
            conn = http.client.HTTPConnection("127.0.0.1", tunnel.port, timeout=self._timeout)

        headers: dict[str, str] = {
            "Accept": "application/json, text/html;q=0.9, */*;q=0.8",
            "Connection": "close",
            # 3x-ui 3.4+ 的 React 面板会拒绝没有该请求头的登录请求。
            "X-Requested-With": "XMLHttpRequest",
        }
        if self._cookie:
            headers["Cookie"] = self._cookie
        if self._csrf_token and method not in ("GET", "HEAD", "OPTIONS", "TRACE"):
            headers["X-CSRF-Token"] = self._csrf_token

        payload: bytes | None = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif form is not None:
            payload = urllib.parse.urlencode(form).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"

        url = f"{self._base_path}{path}"
        if payload is not None:
            headers["Content-Length"] = str(len(payload))
        try:
            conn.putrequest(method, url, skip_host=True)
            conn.putheader("Host", self._host_header or "127.0.0.1")
            for name, value in headers.items():
                conn.putheader(name, value)
            conn.endheaders(payload)
            response = conn.getresponse()
            raw = response.read(2 * 1024 * 1024)
            status = response.status
            cookies = response.msg.get_all("Set-Cookie") or []
        except Exception as exc:  # noqa: BLE001
            conn.close()
            raise PanelApiError(f"无法连接面板接口：{str(exc)[:200]}") from exc
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass

        parsed: dict[str, Any] | None = None
        text = raw.decode("utf-8", errors="replace")
        if text.strip():
            try:
                candidate = json.loads(text)
                if isinstance(candidate, dict):
                    parsed = candidate
            except ValueError:
                parsed = None
        self._merge_cookies(cookies)
        csrf_match = _CSRF_META_RE.search(text)
        if csrf_match is not None:
            self._csrf_token = csrf_match.group(1)
        return status, parsed, cookies

    def _api(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        status, payload, _cookies = self._request(method, path, body=body)
        if status == 404:
            raise PanelApiError("面板接口不存在（可能不是 3x-ui 或版本不兼容）")
        if status >= 400:
            raise PanelApiError(f"面板接口返回 HTTP {status}")
        if payload is None:
            raise PanelApiError("面板接口返回了非 JSON 响应")
        if payload.get("success") is False:
            message = str(payload.get("msg") or "面板拒绝了请求")
            raise PanelApiError(message[:300])
        return payload.get("obj")

    # ---- 业务 ----------------------------------------------------
    def _prime_login_context(self) -> None:
        """读取登录页下发的 CSRF Token 和初始 Cookie。

        3x-ui 3.4 起使用新的 React 登录页：POST /login 前必须先访问
        ``<webBasePath>/``，从页面 meta 标签取得 CSRF Token，并保留
        Set-Cookie。否则登录接口会直接返回 HTTP 403。
        """

        self._request("GET", "/")

    def login(self) -> bool:
        self._prime_login_context()
        status, payload, cookies = self._request(
            "POST",
            "/login",
            form={"username": self._username, "password": self._password},
        )
        if status == 403:
            # 会话或 CSRF Token 可能在登录页加载与提交之间发生轮换。
            self._prime_login_context()
            status, payload, cookies = self._request(
                "POST",
                "/login",
                form={"username": self._username, "password": self._password},
            )
        if status >= 400:
            raise PanelApiError(f"面板登录失败（HTTP {status}）")
        if payload is not None and payload.get("success") is False:
            raise PanelApiError("面板登录失败：用户名或密码不正确")
        if not self._cookie:
            # 少数版本登录成功后不返回 JSON，只设置 Cookie
            raise PanelApiError("面板登录失败：未获得会话 Cookie")
        self._load_csrf_token()
        return True

    def _load_csrf_token(self) -> None:
        """读取登录后的 CSRF Token；不同 3x-ui 版本的来源不同。"""

        status, payload, _cookies = self._request("GET", "/csrf-token")
        if status < 400 and payload is not None:
            if payload.get("success") is False:
                raise PanelApiError("面板 CSRF 令牌获取失败")
            token = payload.get("obj")
            if isinstance(token, str) and token:
                self._csrf_token = token
                return

        # 新版本的登录页/控制台页面也会在 meta 标签中下发 Token。
        self._request("GET", "/panel/")
        if not self._csrf_token:
            self._prime_login_context()

    def list_inbounds(self) -> list[XuiInbound]:
        obj = self._api("GET", "/panel/api/inbounds/list")
        if not isinstance(obj, list):
            return []
        return [XuiInbound(item) for item in obj if isinstance(item, dict)]

    def get_inbound(self, inbound_id: int) -> XuiInbound | None:
        obj = self._api("GET", f"/panel/api/inbounds/get/{inbound_id}")
        return XuiInbound(obj) if isinstance(obj, dict) else None

    def add_inbound(self, payload: dict[str, Any]) -> Any:
        return self._api("POST", "/panel/api/inbounds/add", payload)

    def update_inbound(self, inbound_id: int, payload: dict[str, Any]) -> Any:
        return self._api("POST", f"/panel/api/inbounds/update/{inbound_id}", payload)

    def delete_inbound(self, inbound_id: int) -> Any:
        return self._api("POST", f"/panel/api/inbounds/del/{inbound_id}")

    def set_enable(self, inbound_id: int, enable: bool) -> Any:
        return self._api(
            "POST", f"/panel/api/inbounds/setEnable/{inbound_id}", {"enable": enable}
        )


def build_inbound_payload(
    *,
    protocol: str,
    port: int,
    remark: str,
    listen: str = "",
    settings: dict[str, Any] | None = None,
    stream_settings: dict[str, Any] | None = None,
    sniffing: dict[str, Any] | None = None,
    enable: bool = True,
    inbound_id: int | None = None,
) -> dict[str, Any]:
    """把字典字段序列化成 3x-ui 需要的 JSON 字符串。"""

    payload: dict[str, Any] = {
        "up": 0,
        "down": 0,
        "total": 0,
        "remark": remark,
        "enable": enable,
        "expiryTime": 0,
        "listen": listen,
        "port": port,
        "protocol": protocol,
        "settings": json.dumps(settings or {}, ensure_ascii=False),
        "streamSettings": json.dumps(stream_settings or {}, ensure_ascii=False),
        "sniffing": json.dumps(sniffing or {}, ensure_ascii=False),
    }
    if inbound_id is not None:
        payload["id"] = inbound_id
    return payload
