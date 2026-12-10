"""交互式 SSH 终端桥接。

Paramiko 的 ``Channel`` 是阻塞 API，直接放进 FastAPI 的事件循环会卡住整个进程。
这里用一条守护线程承担通道读写：

* 线程把远端输出放进 :class:`asyncio.Queue`，由 WebSocket 任务发送给浏览器；
* 浏览器输入与窗口尺寸变化放入线程安全队列，由同一条线程写回远端。

线程读超时固定为 50ms，保证键盘输入不会长时间滞留在队列里。
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import queue
import socket
import threading
from typing import Any

from app.services.vps.ssh import ShellChannel

logger = logging.getLogger(__name__)

READ_CHUNK = 65536
OUTPUT_QUEUE_SIZE = 1024
MAX_PENDING_INPUT = 1024 * 1024

_DATA = "data"
_RESIZE = "resize"
_STOP = "stop"


class TerminalBridge:
    """把 SSH Shell 通道与 asyncio 事件循环连接起来。"""

    def __init__(self, channel: ShellChannel, loop: asyncio.AbstractEventLoop) -> None:
        self._channel = channel
        self._loop = loop
        self._output: "asyncio.Queue[bytes | None]" = asyncio.Queue(
            maxsize=OUTPUT_QUEUE_SIZE
        )
        self._commands: "queue.Queue[tuple[str, Any]]" = queue.Queue()
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._pump, name="vps-ssh-terminal", daemon=True
        )
        self.exit_code: int | None = None

    @property
    def output(self) -> "asyncio.Queue[bytes | None]":
        return self._output

    def start(self) -> None:
        self._thread.start()

    def send(self, data: bytes) -> None:
        if data:
            self._commands.put((_DATA, data))

    def resize(self, cols: int, rows: int) -> None:
        self._commands.put((_RESIZE, (cols, rows)))

    def close(self) -> None:
        """请求线程退出并关闭远端通道（可从任意线程调用）。"""

        self._stop.set()
        self._commands.put((_STOP, None))
        with contextlib.suppress(Exception):
            self._channel.close()
        if self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=3.0)

    # ------------------------------------------------------------------
    # 读线程
    # ------------------------------------------------------------------

    def _pump(self) -> None:
        pending = bytearray()
        try:
            while not self._stop.is_set():
                try:
                    data = self._channel.recv(READ_CHUNK)
                except socket.timeout:
                    data = b""
                except Exception:  # noqa: BLE001 - 通道异常关闭时结束会话
                    logger.debug("SSH 终端读取结束", exc_info=True)
                    break

                if data:
                    self._deliver(data)
                elif self._channel.closed or self._channel.exit_status_ready():
                    break

                self._drain_commands(pending)
                if pending:
                    remaining = self._write(pending)
                    if remaining is None:
                        break
                    pending = remaining
        finally:
            self._finish()

    def _drain_commands(self, pending: bytearray) -> None:
        while True:
            try:
                kind, payload = self._commands.get_nowait()
            except queue.Empty:
                return
            if kind == _DATA:
                if isinstance(payload, (bytes, bytearray)):
                    pending.extend(payload)
                    if len(pending) > MAX_PENDING_INPUT:
                        del pending[: len(pending) - MAX_PENDING_INPUT]
            elif kind == _RESIZE:
                cols, rows = payload
                with contextlib.suppress(Exception):
                    self._channel.resize_pty(width=int(cols), height=int(rows))
            elif kind == _STOP:
                return

    def _write(self, pending: bytearray) -> bytearray | None:
        try:
            sent = self._channel.send(bytes(pending))
        except socket.timeout:
            return pending
        except Exception:  # noqa: BLE001 - 写失败说明通道已不可用
            logger.debug("SSH 终端写入结束", exc_info=True)
            return None
        if sent > 0:
            del pending[:sent]
        return pending

    def _deliver(self, data: bytes) -> None:
        """把远端输出交给事件循环；积压时丢弃最旧的块，避免阻塞读线程。"""

        def push() -> None:
            if self._output.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    self._output.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                self._output.put_nowait(data)

        with contextlib.suppress(RuntimeError):
            self._loop.call_soon_threadsafe(push)

    def _finish(self) -> None:
        with contextlib.suppress(Exception):
            self.exit_code = self._channel.recv_exit_status()
        with contextlib.suppress(RuntimeError):
            asyncio.run_coroutine_threadsafe(self._output.put(None), self._loop)
