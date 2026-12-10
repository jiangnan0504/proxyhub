"""本机 Clash 实测结果的内存存储。

ProxyHub 部署在境外 VPS 时，服务器侧只能探测端口，无法代表国内网络体验，
也无法完成 Hysteria2 / TUIC 的 QUIC 握手。这里保存由本机 Clash（或后续的
国内探针）主动上报的实测结果，节点测试接口会优先使用仍在有效期内的上报值。

结果只保存在当前进程内：后端重启后需要等下一次上报。这与项目的单进程部署
约束一致，不引入跨进程共享状态。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from threading import Lock

from app.models.mixins import utcnow


@dataclass(frozen=True)
class ReportedProbe:
    """一条外部实测结果。"""

    node_id: int
    available: bool
    latency_ms: int | None
    status: str
    detail: str | None
    source: str
    checked_at: datetime


class ProbeReportStore:
    """线程安全的最新实测结果存储。"""

    def __init__(self) -> None:
        self._lock = Lock()
        self._reports: dict[int, ReportedProbe] = {}

    def record(self, reports: list[ReportedProbe]) -> int:
        """写入一批结果，返回实际写入条数。"""
        if not reports:
            return 0
        with self._lock:
            for report in reports:
                self._reports[report.node_id] = report
        return len(reports)

    def fresh(self, ttl_seconds: int) -> dict[int, ReportedProbe]:
        """返回仍在有效期内的结果，并顺手清理过期项。"""
        ttl = max(1, int(ttl_seconds))
        cutoff = utcnow() - timedelta(seconds=ttl)
        with self._lock:
            expired = [node_id for node_id, report in self._reports.items() if report.checked_at < cutoff]
            for node_id in expired:
                del self._reports[node_id]
            return dict(self._reports)

    def clear(self) -> None:
        """清空全部结果（测试与运维使用）。"""
        with self._lock:
            self._reports.clear()


probe_reports = ProbeReportStore()
