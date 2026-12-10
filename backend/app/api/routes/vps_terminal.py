"""VPS 交互式 SSH 终端（WebSocket）。

浏览器的 WebSocket 不能自定义 ``Authorization`` 头，因此登录令牌通过
``Sec-WebSocket-Protocol`` 传递：客户端提供 ``proxyhub.v1`` 和令牌两个子协议，
服务端只回选 ``proxyhub.v1``。令牌不会出现在 URL 或反向代理的访问日志里。

协议：

* 客户端 → 服务端：二进制帧为键盘输入原始字节；文本帧为 JSON 控制消息
  （``{"type": "resize", "cols": 120, "rows": 32}``）。
* 服务端 → 客户端：二进制帧为 PTY 原始输出；文本帧为
  ``status`` / ``ready`` / ``exit`` / ``error`` 事件。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.api.deps import authenticate_token
from app.core.config import get_settings
from app.core.redaction import safe_error_message
from app.db.session import get_session_factory
from app.models.vps import VpsServer
from app.services.backup_service import require_not_maintenance
from app.services.errors import AuthUnavailableError, ServiceError, UnauthorizedError
from app.services.vps import service
from app.services.vps.ssh import SshSession, open_session
from app.services.vps.terminal import TerminalBridge

logger = logging.getLogger(__name__)

PROTOCOL = "proxyhub.v1"
DEFAULT_COLS = 120
DEFAULT_ROWS = 32
MAX_COLS = 1000
MAX_ROWS = 400

ws_router = APIRouter(prefix="/vps", tags=["VPS 管理"])


def _subprotocols(websocket: WebSocket) -> list[str]:
    raw = websocket.headers.get("sec-websocket-protocol", "")
    return [item.strip() for item in raw.split(",") if item.strip()]


def _dimension(websocket: WebSocket, name: str, default: int, maximum: int) -> int:
    try:
        value = int(websocket.query_params.get(name, default))
    except (TypeError, ValueError):
        return default
    return max(2, min(value, maximum))


async def _send_json(websocket: WebSocket, payload: dict[str, object]) -> None:
    await websocket.send_text(json.dumps(payload, ensure_ascii=False))


async def _forward_output(websocket: WebSocket, bridge: TerminalBridge) -> None:
    while True:
        chunk = await bridge.output.get()
        if chunk is None:
            return
        await websocket.send_bytes(chunk)


async def _forward_input(websocket: WebSocket, bridge: TerminalBridge) -> None:
    while True:
        message = await websocket.receive()
        if message["type"] == "websocket.disconnect":
            raise WebSocketDisconnect(code=int(message.get("code") or 1000))
        data = message.get("bytes")
        if data:
            bridge.send(data)
            continue
        text = message.get("text")
        if not text:
            continue
        try:
            payload = json.loads(text)
        except ValueError:
            bridge.send(text.encode("utf-8"))
            continue
        if not isinstance(payload, dict):
            continue
        kind = payload.get("type")
        if kind == "resize":
            try:
                cols = int(payload.get("cols", 0))
                rows = int(payload.get("rows", 0))
            except (TypeError, ValueError):
                continue
            if cols >= 2 and rows >= 2:
                bridge.resize(min(cols, MAX_COLS), min(rows, MAX_ROWS))
        elif kind == "input" and isinstance(payload.get("data"), str):
            bridge.send(str(payload["data"]).encode("utf-8"))


async def _pump_terminal(websocket: WebSocket, bridge: TerminalBridge) -> None:
    output_task = asyncio.create_task(_forward_output(websocket, bridge))
    input_task = asyncio.create_task(_forward_input(websocket, bridge))
    try:
        done, _pending = await asyncio.wait(
            {output_task, input_task}, return_when=asyncio.FIRST_COMPLETED
        )
        for task in done:
            error = task.exception()
            if error is not None:
                raise error
        if output_task in done:
            await _send_json(websocket, {"type": "exit", "code": bridge.exit_code})
    finally:
        for task in (output_task, input_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(output_task, input_task, return_exceptions=True)


async def _close_resources(
    websocket: WebSocket, ssh: SshSession | None, bridge: TerminalBridge | None
) -> None:
    if bridge is not None:
        with contextlib.suppress(Exception):
            await asyncio.to_thread(bridge.close)
    if ssh is not None:
        with contextlib.suppress(Exception):
            await asyncio.to_thread(ssh.close)
    with contextlib.suppress(Exception):
        await websocket.close(code=1000)


@ws_router.websocket("/servers/{server_id}/terminal")
async def ssh_terminal(websocket: WebSocket, server_id: int) -> None:
    offered = _subprotocols(websocket)
    token = next((item for item in offered if item != PROTOCOL), None)
    if PROTOCOL not in offered or not token:
        await websocket.close(code=4400)
        return

    try:
        require_not_maintenance()
    except ServiceError:
        await websocket.close(code=4403)
        return

    settings = get_settings()
    session_factory = get_session_factory()
    with session_factory() as db:
        try:
            authenticate_token(db, settings, token)
        except (UnauthorizedError, AuthUnavailableError):
            await websocket.close(code=4401)
            return
        server = db.get(VpsServer, server_id)
        if server is None:
            await websocket.close(code=4404)
            return
        target = service.target_for(server)
        fingerprint = server.host_key_fingerprint

    cols = _dimension(websocket, "cols", DEFAULT_COLS, MAX_COLS)
    rows = _dimension(websocket, "rows", DEFAULT_ROWS, MAX_ROWS)

    await websocket.accept(subprotocol=PROTOCOL)
    await _send_json(websocket, {"type": "status", "state": "connecting"})

    operation_id: int | None = None
    with session_factory() as db:
        with contextlib.suppress(Exception):
            operation_id = service.begin_terminal_operation(
                db, server, cols=cols, rows=rows
            )

    started = time.monotonic()
    ssh: SshSession | None = None
    bridge: TerminalBridge | None = None
    error: str | None = None
    try:
        ssh = await asyncio.to_thread(open_session, target, fingerprint)
        with session_factory() as db:
            fresh = db.get(VpsServer, server_id)
            if fresh is not None:
                service.remember_host_key(db, fresh, ssh)
        channel = await asyncio.to_thread(ssh.open_shell, width=cols, height=rows)
        bridge = TerminalBridge(channel, asyncio.get_running_loop())
        bridge.start()
        await _send_json(websocket, {"type": "ready"})
        await _pump_terminal(websocket, bridge)
    except WebSocketDisconnect:
        pass
    except Exception as exc:  # noqa: BLE001 - 连接失败需要回传给浏览器
        error = safe_error_message(exc)
        logger.info("VPS 终端会话失败：server=%s error=%s", server_id, error)
        with contextlib.suppress(Exception):
            await _send_json(
                websocket,
                {"type": "error", "message": error, "code": getattr(exc, "code", None)},
            )
    finally:
        # 审计记录先落库：即使连接被取消，也不留下永久 running 的记录。
        duration_ms = int((time.monotonic() - started) * 1000)
        exit_code = bridge.exit_code if bridge is not None else None
        with session_factory() as db:
            with contextlib.suppress(Exception):
                service.finish_terminal_operation(
                    db,
                    operation_id,
                    result={
                        "cols": cols,
                        "rows": rows,
                        "duration_ms": duration_ms,
                        "exit_code": exit_code,
                    },
                    error=error,
                    duration_ms=duration_ms,
                )
        cleanup = asyncio.create_task(_close_resources(websocket, ssh, bridge))
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.shield(cleanup)
