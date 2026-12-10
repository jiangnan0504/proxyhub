"""后台操作的进程内互斥锁。

作用范围与限制：
* 锁按"资源类型 + 资源 id"维护在**当前进程内**，用于防止同一资源被并发处理：
  * ``subscription_refresh_lock``：同一订阅的刷新；
  * ``ddns_sync_lock``：同一 DDNS 记录的同步。
* FastAPI 的同步路由运行在线程池中，没有这层互斥时，两个同时到达的请求
  会各读一份快照再各自写回，可能互相覆盖统计并产生重复写入。
* 该锁**只覆盖单进程**：使用 ``uvicorn --workers > 1`` 或多副本部署时，
  不同进程之间不共享锁，需要数据库层面的互斥（本阶段不引入，见 README）。
* 未引入任何分布式锁，避免未经验证的复杂度。

拿不到锁时立即失败（返回 409），而不是排队等待：这些操作包含网络请求，
排队会长时间占用请求线程，也会让"正在执行"的语义变得含糊。
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager

from app.services.errors import ConflictError

_registry_guard = threading.Lock()
_locks: dict[tuple[str, int], threading.Lock] = {}

SUBSCRIPTION_NAMESPACE = "subscription"
DDNS_NAMESPACE = "ddns"
CONFIG_NAMESPACE = "config"
CONFIG_RESOURCE_ID = 0


def _lock_for(namespace: str, resource_id: int) -> threading.Lock:
    with _registry_guard:
        token = (namespace, int(resource_id))
        lock = _locks.get(token)
        if lock is None:
            lock = threading.Lock()
            _locks[token] = lock
        return lock


@contextmanager
def _acquire(namespace: str, resource_id: int, message: str) -> Iterator[None]:
    lock = _lock_for(namespace, resource_id)
    if not lock.acquire(blocking=False):
        raise ConflictError(message)
    try:
        yield
    finally:
        lock.release()


@contextmanager
def subscription_refresh_lock(subscription_id: int) -> Iterator[None]:
    """为单个订阅加互斥锁；已被占用时抛出 :class:`ConflictError`。"""
    with _acquire(
        SUBSCRIPTION_NAMESPACE, subscription_id, "该订阅正在刷新中，请稍后再试"
    ):
        yield


@contextmanager
def ddns_sync_lock(record_id: int) -> Iterator[None]:
    """为单条 DDNS 记录加互斥锁；已被占用时抛出 :class:`ConflictError`。"""
    with _acquire(DDNS_NAMESPACE, record_id, "该 DDNS 记录正在同步中，请稍后再试"):
        yield


@contextmanager
def mihomo_generate_lock() -> Iterator[None]:
    """为 Mihomo 配置生成加进程内互斥锁。

    手动生成与订阅刷新后的自动生成共用这一把锁：同一时间只允许一个生成任务
    读取节点并原子替换 ``mihomo.yaml``，避免两份配置互相覆盖。
    """
    with _acquire(
        CONFIG_NAMESPACE,
        CONFIG_RESOURCE_ID,
        "配置正在生成中，请稍后再试",
    ):
        yield


def reset_refresh_locks() -> None:
    """清空锁注册表（仅供测试使用）。"""
    with _registry_guard:
        _locks.clear()


__all__ = [
    "ddns_sync_lock",
    "mihomo_generate_lock",
    "reset_refresh_locks",
    "subscription_refresh_lock",
]
