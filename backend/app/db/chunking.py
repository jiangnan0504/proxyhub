"""SQLite 批量查询分片。

SQLite 对单条 SQL 语句绑定的参数个数有上限（现代构建为 32766，较老的为 999）。
``WHERE col IN (?, ?, ...)`` 会把列表里的每个值都展开成一个参数，
批量导入或刷新成千上万个节点时会触碰该上限并抛出 ``OperationalError``。

因此所有"把列表绑定进 ``IN``"的地方都必须先分片。
:data:`DEFAULT_CHUNK_SIZE` 取 500，远低于任何已知的 SQLite 上限，
同时也不会让单条语句过短而显著增加往返次数。
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import TypeVar

T = TypeVar("T")

DEFAULT_CHUNK_SIZE = 500


def iter_chunks(values: Iterable[T], size: int | None = None) -> Iterator[list[T]]:
    """把可迭代对象切成固定大小的列表，惰性产出。

    ``size`` 为 ``None`` 时使用模块级 :data:`DEFAULT_CHUNK_SIZE`（运行时读取，
    便于测试用较小分片覆盖边界）。空输入不产出任何分片。
    """
    chunk_size = DEFAULT_CHUNK_SIZE if size is None else int(size)
    if chunk_size < 1:
        raise ValueError("分片大小必须为正整数")

    batch: list[T] = []
    for value in values:
        batch.append(value)
        if len(batch) >= chunk_size:
            yield batch
            batch = []
    if batch:
        yield batch