"""内置的本地 mock provider（第四阶段 D）。

它**完全不访问网络**，只把调用记录下来供测试与界面展示，用于在真实适配器接入前
把"记录 → 解析公网地址 → 提交更新 → 写任务日志"的完整链路跑通。

测试可以通过 :func:`mock_calls` 断言调用参数；``config={"simulate_failure": true}``
用于确定性地验证失败保护（不会有任何真实副作用）。
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any

from app.services.ddns.base import (
    DdnsProvider,
    DdnsProviderError,
    DdnsUpdateResult,
    ProviderDescriptor,
)


@dataclass(frozen=True)
class MockCall:
    domain: str
    ip: str
    ttl: int


_calls: list[MockCall] = []
_guard = threading.Lock()


def mock_calls() -> list[MockCall]:
    """返回 mock provider 收到过的调用（副本）。"""
    with _guard:
        return list(_calls)


def reset_mock_calls() -> None:
    """清空调用记录（仅供测试使用）。"""
    with _guard:
        _calls.clear()


class MockDdnsProvider(DdnsProvider):
    """不联网的本地 provider。"""

    SLUG = "mock"

    @property
    def descriptor(self) -> ProviderDescriptor:
        return ProviderDescriptor(
            slug=self.SLUG,
            display_name="本地 Mock（不联网）",
            summary=(
                "仅用于验证 DDNS 流程，不会连接任何真实 DNS 服务，"
                "也不会修改真实域名解析。"
            ),
            requires_credentials=False,
            real_network=False,
            record_types=("A",),
        )

    def update_a_record(
        self,
        *,
        domain: str,
        ip: str,
        ttl: int,
        config: dict[str, Any],
    ) -> DdnsUpdateResult:
        if bool(config.get("simulate_failure")):
            # 只暴露一个稳定的失败语义，便于测试失败保护；不含任何敏感内容。
            raise DdnsProviderError("mock provider 被配置为模拟失败")

        with _guard:
            _calls.append(MockCall(domain=domain, ip=ip, ttl=ttl))
        return DdnsUpdateResult(
            changed=True,
            message=f"mock provider 已记录 A 记录：{domain} → {ip}",
        )


__all__ = ["MockCall", "MockDdnsProvider", "mock_calls", "reset_mock_calls"]