"""S-UI 面板客户端。

S-UI 的会话登录与 3x-ui 完全不同：登录表单字段是 ``user`` / ``pass``，
成功后由 ``/api/login`` 下发 Cookie，后续接口复用该 Cookie。面板的
``webPath`` 同时是 API 前缀，因此路径配置为 ``/app`` 时登录地址是
``/app/api/login``，不能只访问 ``/api/login``。

所有请求都经 SSH 隧道访问 ``127.0.0.1:<面板端口>``，不需要面板对公网暴露。
"""

from __future__ import annotations

import http.client
import json
import logging
import urllib.parse
from dataclasses import dataclass
from typing import Any

from app.services.vps.errors import PanelApiError
from app.services.vps.ssh import LocalTunnel, SshSession

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 20.0


def _normalize_base_path(value: str | None) -> str:
    path = (value or "/").strip()
    if not path.startswith("/"):
        path = "/" + path
    path = path.rstrip("/")
    return "" if path == "/" else path


def _json_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return []
        return parsed if isinstance(parsed, list) else []
    return []


def _json_object(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


@dataclass(frozen=True)
class SuiClientLink:
    uri: str
    remark: str
    client_id: int
    client_name: str
    client_remark: str
    enabled: bool


@dataclass
class SuiClient:
    raw: dict[str, Any]

    @property
    def id(self) -> int:
        return int(self.raw.get("id") or 0)

    @property
    def name(self) -> str:
        return str(self.raw.get("name") or "")

    @property
    def remark(self) -> str:
        return str(self.raw.get("remark") or "")

    @property
    def enabled(self) -> bool:
        return bool(self.raw.get("enable"))

    @property
    def inbound_ids(self) -> list[int]:
        return [int(item) for item in _json_list(self.raw.get("inbounds")) if str(item).isdigit()]

    @property
    def links(self) -> list[dict[str, str]]:
        rows = _json_list(self.raw.get("links"))
        return [
            {str(key): str(value) for key, value in item.items()}
            for item in rows
            if isinstance(item, dict)
        ]


@dataclass
class SuiInbound:
    raw: dict[str, Any]

    @property
    def id(self) -> int:
        return int(self.raw.get("id") or 0)

    @property
    def protocol(self) -> str:
        return str(self.raw.get("type") or "")

    @property
    def port(self) -> int:
        return int(self.raw.get("listen_port") or 0)

    @property
    def remark(self) -> str:
        return str(self.raw.get("tag") or "")

    @property
    def listen(self) -> str:
        return str(self.raw.get("listen") or "")

    @property
    def enabled(self) -> bool:
        return bool(self.raw.get("enable", True))

    @property
    def client_count(self) -> int:
        users = self.raw.get("users")
        return len(users) if isinstance(users, list) else 0

    @property
    def settings(self) -> dict[str, Any]:
        users = self.raw.get("users")
        return {"users": users} if isinstance(users, list) else {}

    @property
    def stream_settings(self) -> dict[str, Any]:
        tls = self.raw.get("tls")
        return {"tls": tls} if tls else {}

    @property
    def sniffing(self) -> dict[str, Any]:
        return {}

    def to_read(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "remark": self.remark,
            "protocol": self.protocol,
            "port": self.port,
            "listen": self.listen,
            "enabled": self.enabled,
            "total": 0,
            "up": int(self.raw.get("up") or 0),
            "down": int(self.raw.get("down") or 0),
            "client_count": self.client_count,
            "expiry_time": 0,
            "tag": self.raw.get("tag"),
            "settings": self.settings,
            "stream_settings": self.stream_settings,
            "sniffing": self.sniffing,
        }


@dataclass
class SuiTls:
    raw: dict[str, Any]

    @property
    def id(self) -> int:
        return int(self.raw.get("id") or 0)

    @property
    def name(self) -> str:
        return str(self.raw.get("name") or "")

    @property
    def server(self) -> dict[str, Any]:
        return _json_object(self.raw.get("server"))

    @property
    def client(self) -> dict[str, Any]:
        return _json_object(self.raw.get("client"))


class SuiPanelClient:
    """一个 S-UI 面板连接（登录 + 调用接口），用完后调用 :meth:`close`。"""

    def __init__(
        self,
        session: SshSession,
        *,
        port: int,
        base_path: str = "/app",
        scheme: str = "http",
        username: str,
        password: str,
        host_header: str | None = None,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self._session = session
        self._port = port
        self._base_path = _normalize_base_path(base_path)
        self._scheme = scheme if scheme in ("http", "https") else "http"
        self._username = username
        self._password = password
        self._host_header = host_header.strip() if host_header else None
        self._timeout = timeout
        self._tunnel: LocalTunnel | None = None
        self._cookie: str | None = None

    def close(self) -> None:
        if self._tunnel is not None:
            self._tunnel.close()
            self._tunnel = None

    def __enter__(self) -> "SuiPanelClient":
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

    def _request(
        self,
        method: str,
        path: str,
        *,
        form: dict[str, str] | None = None,
        query: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any] | None, list[str]]:
        tunnel = self._ensure_tunnel()
        if self._scheme == "https":
            import ssl

            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                "127.0.0.1",
                tunnel.port,
                timeout=self._timeout,
                context=ssl._create_unverified_context(),  # noqa: S323 - 隧道内证书
            )
        else:
            conn = http.client.HTTPConnection("127.0.0.1", tunnel.port, timeout=self._timeout)

        if query:
            encoded_query = urllib.parse.urlencode(query)
            path = f"{path}?{encoded_query}"

        headers: dict[str, str] = {
            "Accept": "application/json, text/plain, */*",
            "Connection": "close",
            "X-Requested-With": "XMLHttpRequest",
        }
        if self._host_header:
            headers["Host"] = self._host_header
        if self._cookie:
            headers["Cookie"] = self._cookie

        body: bytes | None = None
        if form is not None:
            body = urllib.parse.urlencode(form).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"

        try:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            raw = response.read()
            cookies = [
                value
                for name, value in response.getheaders()
                if name.lower() == "set-cookie"
            ]
            status = response.status
        finally:
            conn.close()

        self._merge_cookies(cookies)
        if not raw:
            return status, None, cookies
        try:
            payload = json.loads(raw.decode("utf-8", errors="replace"))
        except (TypeError, ValueError):
            return status, None, cookies
        return status, payload if isinstance(payload, dict) else None, cookies

    def _api_path(self, action: str) -> str:
        prefix = self._base_path or ""
        return f"{prefix}/api/{action}"

    def _api(
        self,
        method: str,
        action: str,
        *,
        form: dict[str, str] | None = None,
        query: dict[str, str] | None = None,
    ) -> Any:
        status, payload, _cookies = self._request(
            method, self._api_path(action), form=form, query=query
        )
        if status == 401:
            raise PanelApiError("S-UI 会话无效或已过期")
        if status == 404:
            raise PanelApiError("S-UI 接口不存在（请检查面板端口与 Web Path）")
        if status >= 400:
            raise PanelApiError(f"S-UI 接口返回 HTTP {status}")
        if payload is None:
            raise PanelApiError("S-UI 接口返回了非 JSON 响应")
        if payload.get("success") is False:
            raise PanelApiError(str(payload.get("msg") or "S-UI 拒绝了请求")[:300])
        return payload.get("obj")

    def login(self) -> bool:
        status, payload, _cookies = self._request(
            "POST",
            self._api_path("login"),
            form={"user": self._username, "pass": self._password},
        )
        if status >= 400:
            raise PanelApiError(f"S-UI 登录失败（HTTP {status}）")
        if payload is not None and payload.get("success") is False:
            raise PanelApiError("S-UI 登录失败：用户名或密码不正确")
        if not self._cookie:
            raise PanelApiError("S-UI 登录失败：未获得会话 Cookie")
        return True

    def list_inbounds(self) -> list[SuiInbound]:
        obj = self._api("GET", "inbounds")
        rows = obj.get("inbounds") if isinstance(obj, dict) else obj
        if not isinstance(rows, list):
            return []
        return [SuiInbound(item) for item in rows if isinstance(item, dict)]

    def get_inbound(self, inbound_id: int) -> SuiInbound | None:
        obj = self._api("GET", "inbounds", query={"id": str(inbound_id)})
        rows = obj.get("inbounds") if isinstance(obj, dict) else obj
        if not isinstance(rows, list):
            return None
        for item in rows:
            if isinstance(item, dict) and int(item.get("id") or 0) == inbound_id:
                return SuiInbound(item)
        return None

    def list_clients(self) -> list[SuiClient]:
        obj = self._api("GET", "clients")
        rows = obj.get("clients") if isinstance(obj, dict) else obj
        if not isinstance(rows, list):
            return []
        return [SuiClient(item) for item in rows if isinstance(item, dict)]

    def get_client(self, client_id: int) -> SuiClient | None:
        obj = self._api("GET", "clients", query={"id": str(client_id)})
        rows = obj.get("clients") if isinstance(obj, dict) else obj
        if not isinstance(rows, list):
            return None
        for item in rows:
            if isinstance(item, dict) and int(item.get("id") or 0) == client_id:
                return SuiClient(item)
        return None

    def list_tls(self) -> list[SuiTls]:
        obj = self._api("GET", "tls")
        rows = obj.get("tls") if isinstance(obj, dict) else obj
        if not isinstance(rows, list):
            return []
        return [SuiTls(item) for item in rows if isinstance(item, dict)]

    def _save(
        self,
        object_name: str,
        action: str,
        data: Any,
        *,
        init_users: str = "",
    ) -> Any:
        return self._api(
            "POST",
            "save",
            form={
                "object": object_name,
                "action": action,
                "data": json.dumps(data, ensure_ascii=False),
                "initUsers": init_users,
            },
        )

    def create_tls(self, payload: dict[str, Any]) -> Any:
        return self._save("tls", "new", payload)

    def delete_tls(self, tls_id: int) -> Any:
        return self._save("tls", "del", tls_id)

    def create_client(self, payload: dict[str, Any]) -> Any:
        return self._save("clients", "new", payload)

    def delete_client(self, client_id: int) -> Any:
        return self._save("clients", "del", client_id)

    def create_inbound(self, payload: dict[str, Any], *, client_ids: list[int]) -> Any:
        return self._save(
            "inbounds",
            "new",
            payload,
            init_users=",".join(str(item) for item in client_ids),
        )

    def delete_inbound(self, tag: str) -> Any:
        return self._save("inbounds", "del", tag)

    def list_inbound_links(self, inbound_id: int) -> list[SuiClientLink]:
        inbound = self.get_inbound(inbound_id)
        if inbound is None:
            return []

        links: list[SuiClientLink] = []
        for summary in self.list_clients():
            if inbound_id not in summary.inbound_ids:
                continue
            client = self.get_client(summary.id)
            if client is None:
                continue
            local_links = [link for link in client.links if link.get("uri")]
            matching = [link for link in local_links if link.get("remark") == inbound.remark]
            selected = matching or (local_links if len(client.inbound_ids) == 1 else [])
            for link in selected:
                links.append(
                    SuiClientLink(
                        uri=link["uri"],
                        remark=link.get("remark") or inbound.remark,
                        client_id=client.id,
                        client_name=client.name,
                        client_remark=client.remark,
                        enabled=client.enabled,
                    )
                )
        return links

    def update_settings(self, settings: dict[str, str]) -> Any:
        return self._api(
            "POST",
            "save",
            form={
                "object": "settings",
                "action": "edit",
                "data": json.dumps(settings, ensure_ascii=False),
                "initUsers": "",
            },
        )
