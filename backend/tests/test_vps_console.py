"""SSH 命令控制台与上传辅助逻辑测试。"""

from __future__ import annotations

from collections import deque

import pytest

from app.services.errors import ValidationError
from app.services.vps import service
from app.services.vps.errors import RemoteCommandError
from app.services.vps.ssh import MAX_OUTPUT_BYTES, _drain_channel


class FakeChannel:
    def __init__(self, output_chunks: list[bytes] | None = None) -> None:
        self.output = deque(output_chunks or [])
        self.closed = False

    def recv_ready(self) -> bool:
        return bool(self.output)

    def recv(self, _size: int) -> bytes:
        return self.output.popleft()

    def recv_stderr_ready(self) -> bool:
        return False

    def recv_stderr(self, _size: int) -> bytes:
        return b""

    def exit_status_ready(self) -> bool:
        return not self.output

    def close(self) -> None:
        self.closed = True


def test_drain_channel_keeps_output_bounded_and_discards_overflow() -> None:
    chunks = [b"a" * (64 * 1024)] * 8
    channel = FakeChannel(chunks)
    output, _stderr, truncated = _drain_channel(channel, timeout=5)
    assert len(output) == MAX_OUTPUT_BYTES
    assert truncated is True


def test_drain_channel_times_out_and_closes() -> None:
    channel = FakeChannel()
    channel.exit_status_ready = lambda: False  # type: ignore[method-assign]
    with pytest.raises(RemoteCommandError):
        _drain_channel(channel, timeout=0.01)
    assert channel.closed is True


def test_upload_path_and_mode_validation() -> None:
    assert service.resolve_upload_path("/tmp/", "a b.txt") == "/tmp/a b.txt"
    assert service.resolve_upload_path("/tmp/app.conf", None) == "/tmp/app.conf"
    assert service.parse_upload_mode("0644") == 0o644
    assert service.format_upload_mode(0o600) == "0600"

    with pytest.raises(ValidationError):
        service.resolve_upload_path("relative/file.txt", None)
    with pytest.raises(ValidationError):
        service.resolve_upload_path("/tmp/", None)
    with pytest.raises(ValidationError):
        service.parse_upload_mode("0999")
