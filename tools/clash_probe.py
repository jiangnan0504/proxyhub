#!/usr/bin/env python3
"""从本机 Clash / Mihomo 实测节点延迟，并上报给 ProxyHub。

ProxyHub 部署在境外 VPS 时，服务器侧的 TCP/UDP 端口探测既不代表国内网络
质量，也无法完成 Hysteria2 / TUIC 的协议握手。本脚本运行在国内电脑上，
调用本机 Clash 的 ``/proxies/{name}/delay`` 接口完成真实握手，再把结果
上报给 ProxyHub，供节点管理页优先展示。

脚本只依赖 Python 标准库。Clash Verge 默认使用 Windows 命名管道作为
external-controller；脚本会自动读取其配置，也支持手动指定 TCP 控制器。
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_BASE_URL = "http://127.0.0.1:8080"
DEFAULT_TEST_URL = "https://www.gstatic.com/generate_204"
REPORT_TOKEN_HEADER = "X-ProxyHub-Report-Token"
CLASH_VERGE_DIR = Path(os.environ.get("APPDATA", "")) / "io.github.clash-verge-rev.clash-verge-rev"


def _load_env_file(path: Path) -> None:
    """读取简单 KEY=VALUE 文件；不覆盖已有环境变量。"""
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _config_value(path: Path, key: str) -> str | None:
    if not path.is_file():
        return None
    pattern = re.compile(rf"^\s*{re.escape(key)}\s*:\s*(.*?)\s*$")
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        match = pattern.match(line)
        if match:
            value = match.group(1).strip().strip('"').strip("'")
            return value or None
    return None


def _decode_chunked(data: bytes) -> bytes:
    output = bytearray()
    offset = 0
    while offset < len(data):
        line_end = data.find(b"\r\n", offset)
        if line_end < 0:
            break
        size_text = data[offset:line_end].split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            break
        if size == 0:
            break
        start = line_end + 2
        output.extend(data[start : start + size])
        offset = start + size + 2
    return bytes(output)


def _parse_http_response(data: bytes) -> tuple[int, bytes]:
    head, separator, body = data.partition(b"\r\n\r\n")
    if not separator:
        raise RuntimeError("Clash 控制接口返回了无法解析的响应")
    lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
    status_parts = lines[0].split()
    if len(status_parts) < 2 or not status_parts[1].isdigit():
        raise RuntimeError("Clash 控制接口没有返回 HTTP 状态码")
    status = int(status_parts[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if colon:
            headers[name.strip().lower()] = value.strip()
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = _decode_chunked(body)
    return status, body


class ClashController:
    """通过命名管道或 TCP 调用 Mihomo external-controller。"""

    def __init__(self, *, pipe: str | None, address: str | None, secret: str | None) -> None:
        self.pipe = pipe
        self.address = address
        self.secret = secret

    def _headers(self) -> list[str]:
        headers = ["Host: localhost", "Accept: application/json", "Connection: close"]
        if self.secret:
            headers.append(f"Authorization: Bearer {self.secret}")
        return headers

    def _pipe_request(self, path: str) -> tuple[int, bytes]:
        request = "\r\n".join([f"GET {path} HTTP/1.1", *self._headers(), "", ""]).encode("utf-8")
        with open(self.pipe, "r+b", buffering=0) as stream:  # type: ignore[arg-type]
            stream.write(request)
            chunks: list[bytes] = []
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                chunks.append(chunk)
        return _parse_http_response(b"".join(chunks))

    def _tcp_request(self, path: str) -> tuple[int, bytes]:
        if not self.address:
            raise RuntimeError("未配置 Clash external-controller 地址")
        host, _, port_text = self.address.rpartition(":")
        if not host:
            host, port_text = self.address, "9090"
        connection = http.client.HTTPConnection(host.strip("[]"), int(port_text), timeout=20)
        try:
            headers = {line.split(": ", 1)[0]: line.split(": ", 1)[1] for line in self._headers() if ": " in line}
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def get(self, path: str) -> tuple[int, bytes]:
        if self.pipe:
            return self._pipe_request(path)
        return self._tcp_request(path)


@dataclass(frozen=True)
class ProbeOutcome:
    available: bool
    latency_ms: int | None
    status: str
    detail: str | None


def _classify_failure(message: str) -> ProbeOutcome:
    text = message.lower()
    detail = message.strip()[:500] or "Clash 实测失败"
    if "timeout" in text or "deadline" in text or "timed out" in text:
        return ProbeOutcome(False, None, "timeout", detail)
    if "refused" in text:
        return ProbeOutcome(False, None, "refused", detail)
    if "no such host" in text or "dns" in text or "lookup" in text:
        return ProbeOutcome(False, None, "dns_error", detail)
    if "unreachable" in text or "no route" in text:
        return ProbeOutcome(False, None, "unreachable", detail)
    return ProbeOutcome(False, None, "error", detail)


def probe_proxy(
    controller: ClashController,
    proxy_name: str,
    *,
    timeout_ms: int,
    test_url: str,
) -> ProbeOutcome:
    encoded_name = urllib.parse.quote(proxy_name, safe="")
    query = urllib.parse.urlencode({"timeout": timeout_ms, "url": test_url})
    try:
        status, body = controller.get(f"/proxies/{encoded_name}/delay?{query}")
    except (OSError, RuntimeError) as exc:
        return ProbeOutcome(False, None, "error", f"Clash 控制接口不可用：{exc}"[:500])

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        payload = {}

    if status == 200 and isinstance(payload.get("delay"), int):
        return ProbeOutcome(True, payload["delay"], "available", None)
    message = str(payload.get("message") or payload.get("error") or f"HTTP {status}")
    return _classify_failure(message)


def _api_request(
    base_url: str,
    path: str,
    token: str,
    *,
    api_proxy: str | None,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}{path}",
        data=data,
        method=method,
        headers={
            REPORT_TOKEN_HEADER: token,
            "Accept": "application/json",
            **({"Content-Type": "application/json"} if data is not None else {}),
        },
    )
    proxies = {}
    if api_proxy and api_proxy.lower() != "none":
        proxies = {"http": api_proxy, "https": api_proxy}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler(proxies))
    try:
        with opener.open(request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"ProxyHub API 返回 HTTP {exc.code}：{body[:500]}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"无法连接 ProxyHub API：{exc.reason}") from exc


def _resolve_controller(args: argparse.Namespace) -> ClashController:
    pipe = args.pipe or os.environ.get("PROXYHUB_CLASH_PIPE")
    address = args.controller or os.environ.get("PROXYHUB_CLASH_CONTROLLER")
    secret = args.secret or os.environ.get("PROXYHUB_CLASH_SECRET")

    for config_name in ("config.yaml", "clash-verge.yaml"):
        config_path = CLASH_VERGE_DIR / config_name
        pipe = pipe or _config_value(config_path, "external-controller-pipe")
        address = address or _config_value(config_path, "external-controller")
        secret = secret or _config_value(config_path, "secret")

    if pipe:
        return ClashController(pipe=pipe, address=None, secret=secret)
    if address:
        return ClashController(pipe=None, address=address, secret=secret)
    raise RuntimeError("未找到 Clash 控制器，请用 --pipe 或 --controller 指定")


def main() -> int:
    parser = argparse.ArgumentParser(description="从本机 Clash 实测节点延迟并上报 ProxyHub")
    parser.add_argument("--base-url", default=os.environ.get("PROXYHUB_BASE_URL", DEFAULT_BASE_URL))
    parser.add_argument("--token", help="上报令牌；默认读取 PROXYHUB_CLASH_REPORT_TOKEN")
    parser.add_argument("--env-file", type=Path, default=Path(__file__).resolve().parents[1] / ".env")
    parser.add_argument("--pipe", help="Clash external-controller 命名管道")
    parser.add_argument("--controller", help="Clash external-controller TCP 地址，例如 127.0.0.1:9097")
    parser.add_argument("--secret", help="Clash external-controller secret")
    parser.add_argument(
        "--api-proxy",
        help="访问 ProxyHub 使用的 HTTP 代理，例如 http://127.0.0.1:7897；none 表示直连",
    )
    parser.add_argument("--timeout-ms", type=int, default=5000)
    parser.add_argument("--test-url", default=os.environ.get("PROXYHUB_CLASH_TEST_URL", DEFAULT_TEST_URL))
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--dry-run", action="store_true", help="只实测，不上报")
    args = parser.parse_args()

    _load_env_file(args.env_file)
    token = (args.token or os.environ.get("PROXYHUB_CLASH_REPORT_TOKEN") or "").strip()
    if not token:
        print("缺少上报令牌：请设置 PROXYHUB_CLASH_REPORT_TOKEN 或写入 .env", file=sys.stderr)
        return 2

    api_proxy = args.api_proxy or os.environ.get("PROXYHUB_CLASH_API_PROXY")
    if api_proxy is None:
        mixed_port = _config_value(CLASH_VERGE_DIR / "config.yaml", "mixed-port")
        if mixed_port and mixed_port.isdigit() and int(mixed_port) > 0:
            api_proxy = f"http://127.0.0.1:{mixed_port}"
    if api_proxy and api_proxy.lower() != "none":
        print(f"ProxyHub API 代理：{api_proxy}")

    try:
        controller = _resolve_controller(args)
        status, body = controller.get("/proxies")
        if status != 200:
            raise RuntimeError(f"读取 Clash 代理列表失败：HTTP {status}")
        proxies = set(json.loads(body.decode("utf-8")).get("proxies", {}))
        targets = _api_request(
            args.base_url,
            "/api/nodes/probe-targets",
            token,
            api_proxy=api_proxy,
        ).get("items", [])
    except (OSError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"初始化失败：{exc}", file=sys.stderr)
        return 1

    matched = [item for item in targets if item.get("name") in proxies]
    unmatched = [item.get("name", "?") for item in targets if item.get("name") not in proxies]
    print(f"ProxyHub 节点 {len(targets)} 个，Clash 匹配 {len(matched)} 个")
    if unmatched:
        print(f"Clash 中未找到：{', '.join(unmatched[:10])}" + (" …" if len(unmatched) > 10 else ""))
    if not matched:
        return 1

    outcomes: dict[int, ProbeOutcome] = {}
    workers = max(1, min(args.workers, 16))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        future_map = {
            executor.submit(
                probe_proxy,
                controller,
                item["name"],
                timeout_ms=args.timeout_ms,
                test_url=args.test_url,
            ): item
            for item in matched
        }
        for future in as_completed(future_map):
            item = future_map[future]
            try:
                outcomes[int(item["id"])] = future.result()
            except Exception as exc:  # noqa: BLE001 - 单个节点失败不应中断整批上报
                outcomes[int(item["id"])] = ProbeOutcome(False, None, "error", str(exc)[:500])

    available = sum(1 for outcome in outcomes.values() if outcome.available)
    print(f"实测完成：可用 {available} / {len(outcomes)}")
    if args.dry_run:
        for item in matched:
            outcome = outcomes[int(item["id"])]
            latency = f"{outcome.latency_ms} ms" if outcome.latency_ms is not None else outcome.status
            print(f"  {item['name']}: {latency}")
        return 0

    results = [
        {
            "node_id": node_id,
            "available": outcome.available,
            "latency_ms": outcome.latency_ms,
            "status": outcome.status,
            "detail": outcome.detail,
        }
        for node_id, outcome in sorted(outcomes.items())
    ]
    for start in range(0, len(results), 500):
        ack = _api_request(
            args.base_url,
            "/api/nodes/connectivity/report",
            token,
            api_proxy=api_proxy,
            method="POST",
            payload={"source": "clash", "results": results[start : start + 500]},
        )
        print(f"上报完成：接受 {ack.get('accepted', 0)} 条，忽略 {ack.get('ignored', 0)} 条")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
