"""机场订阅维护与手动刷新。

刷新流程严格遵守失败保护：
1. 先完整获取响应（网络阶段不写数据库）。
2. 解析与去重全部在内存中完成。
3. 只有确认存在可用节点后，才在一个事务里更新节点与订阅状态；异常直接回滚。
4. 获取失败、内容无效、内容为空时，一律保留原有节点不动。

刷新状态语义（见 :func:`classify_refresh_status`）：
* ``success``：解析出节点，且没有解析失败的行。
* ``partial``：解析出节点，但有部分行无法解析（统计与错误摘要照实记录）。
* ``empty``：内容格式可识别（空白/仅注释/空的 Base64 列表），确实没有节点。
* ``failed``：无法识别的内容、非法编码，或内容被识别为链接列表但没有任何一行能解析；
  以及网络/HTTP/超限/写入异常。
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.redaction import mask_url, redact_text, safe_error_message
from app.db.chunking import iter_chunks
from app.models.mixins import utcnow
from app.models.node import Node, NodeOrigin
from app.models.node_subscription import NodeSubscription
from app.models.subscription import RefreshStatus, Subscription
from app.services.errors import NotFoundError, ValidationError
from app.services.refresh_lock import subscription_refresh_lock
from app.services.share_link_parser import ParsedNode, SubscriptionParseResult, parse_subscription_content
from app.services.subscription_fetcher import FetchError
from app.services.url_safety import UnsafeUrlError, validate_url_structure

logger = logging.getLogger(__name__)

MAX_ERROR_LENGTH = 500


@dataclass
class RefreshOutcome:
    """一次订阅刷新的结果。"""

    status: str
    added: int = 0
    updated: int = 0
    removed: int = 0
    duplicate: int = 0
    failed: int = 0
    node_count: int = 0
    parsed_total: int = 0
    duration_ms: int = 0
    error: str | None = None
    message: str = ""

    @property
    def ok(self) -> bool:
        """抓取与解析阶段是否成功完成（``empty`` 也属于正常完成）。"""
        return self.status in {
            RefreshStatus.success.value,
            RefreshStatus.partial.value,
            RefreshStatus.empty.value,
        }


def classify_refresh_status(parsed: SubscriptionParseResult) -> str:
    """依据解析结果判定本次刷新状态（纯函数，不涉及数据库）。

    - 解析出节点：有失败行 → ``partial``，否则 ``success``。
    - 没有节点但有失败行：内容被识别为链接列表却全部无法解析 → ``failed``。
    - 没有节点也没有失败行且格式可识别：``empty``（有效但为空）。
    - 其余（``unknown`` 格式 / 非法编码）：``failed``。
    """
    if parsed.nodes:
        return RefreshStatus.partial.value if parsed.failed_count else RefreshStatus.success.value
    if parsed.failed_count:
        return RefreshStatus.failed.value
    if parsed.recognized_format:
        return RefreshStatus.empty.value
    return RefreshStatus.failed.value


@dataclass
class DeleteOutcome:
    """删除订阅的结果。"""

    removed_nodes: int = 0
    kept_nodes: int = 0


def get_subscription(db: Session, subscription_id: int) -> Subscription:
    subscription = db.get(Subscription, subscription_id)
    if subscription is None:
        raise NotFoundError("订阅不存在")
    return subscription


def list_subscriptions(
    db: Session, *, page: int, page_size: int, enabled: bool | None = None
) -> tuple[list[Subscription], int]:
    conditions = []
    if enabled is not None:
        conditions.append(Subscription.enabled.is_(enabled))

    count_statement = select(func.count()).select_from(Subscription)
    list_statement = select(Subscription)
    for condition in conditions:
        count_statement = count_statement.where(condition)
        list_statement = list_statement.where(condition)

    total = db.scalar(count_statement) or 0
    items = list(
        db.scalars(
            list_statement.order_by(Subscription.id.desc()).offset((page - 1) * page_size).limit(page_size)
        )
    )
    return items, total


def _validate_url(url: str) -> str:
    try:
        return validate_url_structure(url)
    except UnsafeUrlError as exc:
        raise ValidationError(exc.message) from exc


def create_subscription(db: Session, *, name: str, url: str, enabled: bool = True) -> Subscription:
    subscription = Subscription(
        name=(name or "").strip(),
        url=_validate_url(url),
        enabled=bool(enabled),
        last_refresh_status=RefreshStatus.never.value,
    )
    if not subscription.name:
        raise ValidationError("订阅名称不能为空")

    db.add(subscription)
    db.commit()
    db.refresh(subscription)
    return subscription


def update_subscription(
    db: Session,
    subscription: Subscription,
    *,
    name: str | None = None,
    url: str | None = None,
    enabled: bool | None = None,
) -> Subscription:
    if name is not None:
        if not name.strip():
            raise ValidationError("订阅名称不能为空")
        subscription.name = name.strip()
    if url is not None:
        subscription.url = _validate_url(url)
    if enabled is not None:
        subscription.enabled = bool(enabled)
        if not enabled:
            # 订阅被停用后不再产生自动刷新任务
            subscription.next_refresh_at = None

    db.commit()
    db.refresh(subscription)
    return subscription


def delete_subscription(db: Session, subscription: Subscription, *, delete_nodes: bool = True) -> DeleteOutcome:
    """删除订阅。

    默认只删除“仅由该订阅提供、且非手动维护”的节点；
    手动节点与仍被其他订阅提供的节点会保留。
    """
    links = list(
        db.scalars(select(NodeSubscription).where(NodeSubscription.subscription_id == subscription.id))
    )
    node_ids = [link.node_id for link in links]

    other_counts: dict[int, int] = {}
    # 分片统计：订阅可能提供成千上万个节点，不能把全部 id 绑进一条 IN
    for chunk in iter_chunks(node_ids):
        rows = db.execute(
            select(NodeSubscription.node_id, func.count())
            .where(
                NodeSubscription.node_id.in_(chunk),
                NodeSubscription.subscription_id != subscription.id,
            )
            .group_by(NodeSubscription.node_id)
        ).all()
        for node_id, count in rows:
            other_counts[node_id] = other_counts.get(node_id, 0) + count

    outcome = DeleteOutcome()
    for node_id in node_ids:
        node = db.get(Node, node_id)
        shared = other_counts.get(node_id, 0) > 0
        removable = (
            delete_nodes
            and not shared
            and node is not None
            and node.origin == NodeOrigin.subscription.value
            and not node.manual_override
        )
        if removable and node is not None:
            db.delete(node)
            outcome.removed_nodes += 1
        else:
            outcome.kept_nodes += 1

    db.delete(subscription)
    db.commit()
    return outcome


def refresh_subscription(db: Session, subscription: Subscription, fetcher) -> RefreshOutcome:
    """手动刷新订阅，带完整失败保护与单进程互斥。

    同一订阅的并发刷新会立即得到 409（:class:`ConflictError`），
    而不是各自读一份快照再互相覆盖统计。
    """
    with subscription_refresh_lock(subscription.id):
        return _refresh_locked(db, subscription, fetcher)


def refresh_subscription_locked(db: Session, subscription: Subscription, fetcher) -> RefreshOutcome:
    """在**调用方已经持有该订阅刷新锁**的前提下执行刷新。

    任务服务需要先写"运行中"的任务记录、再执行刷新，因此互斥由它统一持有。
    除任务服务外不要直接调用本函数，否则会绕过并发保护。
    """
    return _refresh_locked(db, subscription, fetcher)


def _refresh_locked(db: Session, subscription: Subscription, fetcher) -> RefreshOutcome:
    started = time.monotonic()
    subscription_id = subscription.id

    try:
        fetch_result = fetcher.fetch(subscription.url)
    except FetchError as exc:
        logger.info("订阅刷新失败（网络阶段）：订阅 id=%s 原因=%s", subscription_id, exc.code)
        return _record_failure(db, subscription_id, exc.message, started)
    except Exception as exc:  # noqa: BLE001 - 未预期的抓取异常同样按失败处理
        logger.warning("订阅刷新出现未预期错误：订阅 id=%s", subscription_id)
        return _record_failure(db, subscription_id, safe_error_message(exc), started)

    parsed = parse_subscription_content(fetch_result.content)
    status = classify_refresh_status(parsed)

    if status == RefreshStatus.failed.value:
        message = parsed.error_summary() or "订阅内容无法识别，已保留原有节点"
        logger.info(
            "订阅刷新失败（解析阶段）：订阅 id=%s 内容类型=%s 失败行数=%s",
            subscription_id,
            parsed.content_kind,
            parsed.failed_count,
        )
        return _record_failure(db, subscription_id, message, started, failed_lines=parsed.failed_count)

    if status == RefreshStatus.empty.value:
        message = "订阅内容格式有效，但未包含任何节点，已保留原有节点"
        logger.info(
            "订阅内容有效但为空：订阅 id=%s 内容类型=%s",
            subscription_id,
            parsed.content_kind,
        )
        return _record_empty(db, subscription_id, message, started)

    try:
        stats = _apply_refresh(db, subscription, parsed)
        db.commit()
    except Exception:  # noqa: BLE001 - 任何异常都必须回滚，不能留下部分写入
        db.rollback()
        logger.exception("订阅刷新写入失败，已回滚：订阅 id=%s", subscription_id)
        return _record_failure(db, subscription_id, "刷新过程中出现错误，已回滚，原有节点保持不变", started)

    duration_ms = int((time.monotonic() - started) * 1000)
    logger.info(
        "订阅刷新完成：订阅 id=%s 状态=%s 新增=%s 更新=%s 移除=%s 重复=%s 失败=%s 节点数=%s",
        subscription_id,
        stats["status"],
        stats["added"],
        stats["updated"],
        stats["removed"],
        stats["duplicate"],
        stats["failed"],
        stats["node_count"],
    )

    return RefreshOutcome(
        status=stats["status"],
        added=stats["added"],
        updated=stats["updated"],
        removed=stats["removed"],
        duplicate=stats["duplicate"],
        failed=stats["failed"],
        node_count=stats["node_count"],
        parsed_total=parsed.parsed_count,
        duration_ms=duration_ms,
        error=stats["error"],
        message=stats["message"],
    )


def _record_failure(
    db: Session,
    subscription_id: int,
    message: str,
    started: float,
    *,
    failed_lines: int = 0,
) -> RefreshOutcome:
    """记录失败状态；不触碰任何节点数据。"""
    duration_ms = int((time.monotonic() - started) * 1000)
    # 失败原因可能来自传输层，写入前统一脱敏
    safe_message = redact_text(message or "刷新失败")[:MAX_ERROR_LENGTH]
    node_count = 0
    try:
        subscription = db.get(Subscription, subscription_id)
        if subscription is not None:
            subscription.last_refresh_at = utcnow()
            subscription.last_refresh_status = RefreshStatus.failed.value
            subscription.last_error = safe_message
            subscription.last_added = 0
            subscription.last_updated = 0
            subscription.last_removed = 0
            subscription.last_duplicate = 0
            subscription.last_failed = failed_lines
            node_count = subscription.node_count
        db.commit()
    except Exception:  # noqa: BLE001 - 记录失败状态本身不应影响接口返回
        db.rollback()
        logger.warning("记录订阅失败状态时出错：订阅 id=%s", subscription_id)

    return RefreshOutcome(
        status=RefreshStatus.failed.value,
        failed=failed_lines,
        node_count=node_count,
        duration_ms=duration_ms,
        error=safe_message,
        message=safe_message,
    )


def _record_empty(
    db: Session,
    subscription_id: int,
    message: str,
    started: float,
) -> RefreshOutcome:
    """记录"格式有效但暂无节点"；与失败一样不触碰任何节点数据。"""
    duration_ms = int((time.monotonic() - started) * 1000)
    node_count = 0
    try:
        subscription = db.get(Subscription, subscription_id)
        if subscription is not None:
            subscription.last_refresh_at = utcnow()
            subscription.last_refresh_status = RefreshStatus.empty.value
            # 不是错误，因此不写入 last_error（避免前端按错误展示）
            subscription.last_error = None
            subscription.last_added = 0
            subscription.last_updated = 0
            subscription.last_removed = 0
            subscription.last_duplicate = 0
            subscription.last_failed = 0
            # node_count 保持刷新前的值：有效空订阅不会删除旧节点
            node_count = subscription.node_count
        db.commit()
    except Exception:  # noqa: BLE001 - 记录状态本身不应影响接口返回
        db.rollback()
        logger.warning("记录订阅空状态时出错：订阅 id=%s", subscription_id)

    return RefreshOutcome(
        status=RefreshStatus.empty.value,
        node_count=node_count,
        duration_ms=duration_ms,
        error=None,
        message=message,
    )


def _apply_content(node: Node, item: ParsedNode) -> bool:
    """把订阅中的节点内容写入已有节点，返回是否有变化。"""
    changed = False
    if node.name != item.name:
        node.name = item.name
        changed = True
    if node.server != item.server:
        node.server = item.server
        changed = True
    if node.port != item.port:
        node.port = item.port
        changed = True
    if (node.params or {}) != item.params:
        node.params = dict(item.params)
        changed = True
    return changed


def _is_panel_managed(node: Node) -> bool:
    """面板节点由 3x-ui 同步维护，订阅刷新不能覆盖或删除其内容。"""

    return node.origin == NodeOrigin.panel.value or node.panel_id is not None


def _apply_refresh(db: Session, subscription: Subscription, parsed: SubscriptionParseResult) -> dict:
    """在事务内把解析结果同步到数据库。"""
    now: datetime = utcnow()
    fingerprints = [item.fingerprint for item in parsed.nodes]

    # 分片查询已有节点，避免大批量订阅触碰 SQLite 参数上限
    existing_nodes: dict[str, Node] = {}
    for chunk in iter_chunks(fingerprints):
        for node in db.scalars(select(Node).where(Node.fingerprint.in_(chunk))):
            existing_nodes[node.fingerprint] = node
    links = {
        link.node_id: link
        for link in db.scalars(
            select(NodeSubscription).where(NodeSubscription.subscription_id == subscription.id)
        )
    }

    added = updated = duplicate = 0
    seen_node_ids: set[int] = set()

    for item in parsed.nodes:
        node = existing_nodes.get(item.fingerprint)
        if node is None:
            node = Node(
                name=item.name,
                protocol=item.protocol,
                server=item.server,
                port=item.port,
                params=dict(item.params),
                enabled=True,
                origin=NodeOrigin.subscription.value,
                manual_override=False,
                fingerprint=item.fingerprint,
            )
            db.add(node)
            db.flush()
            db.add(NodeSubscription(node_id=node.id, subscription_id=subscription.id, last_seen_at=now))
            seen_node_ids.add(node.id)
            added += 1
            continue

        seen_node_ids.add(node.id)
        link = links.get(node.id)
        if link is None:
            db.add(NodeSubscription(node_id=node.id, subscription_id=subscription.id, last_seen_at=now))
        else:
            link.last_seen_at = now

        if (
            node.manual_override
            or node.origin == NodeOrigin.manual.value
            or _is_panel_managed(node)
        ):
            # 手动维护或面板同步的节点只补来源关系，内容不被覆盖
            duplicate += 1
            continue

        if _apply_content(node, item):
            updated += 1
        else:
            duplicate += 1

    removed = _remove_stale_nodes(db, subscription, links, seen_node_ids)

    db.flush()
    node_count = (
        db.scalar(
            select(func.count())
            .select_from(NodeSubscription)
            .where(NodeSubscription.subscription_id == subscription.id)
        )
        or 0
    )

    status = RefreshStatus.partial.value if parsed.failed_count else RefreshStatus.success.value
    error_summary = parsed.error_summary() if parsed.failed_count else None

    subscription.node_count = node_count
    subscription.last_refresh_at = now
    subscription.last_refresh_status = status
    subscription.last_error = error_summary
    subscription.last_added = added
    subscription.last_updated = updated
    subscription.last_removed = removed
    subscription.last_duplicate = duplicate
    subscription.last_failed = parsed.failed_count

    message = f"新增 {added}，更新 {updated}，移除 {removed}，重复 {duplicate}，解析失败 {parsed.failed_count}"
    return {
        "status": status,
        "added": added,
        "updated": updated,
        "removed": removed,
        "duplicate": duplicate,
        "failed": parsed.failed_count,
        "node_count": node_count,
        "error": error_summary,
        "message": message,
    }


def _remove_stale_nodes(
    db: Session,
    subscription: Subscription,
    links: dict[int, NodeSubscription],
    seen_node_ids: set[int],
) -> int:
    """处理本次订阅不再提供的节点。"""
    stale_links = [link for node_id, link in links.items() if node_id not in seen_node_ids]
    if not stale_links:
        return 0

    stale_node_ids = [link.node_id for link in stale_links]
    other_counts: dict[int, int] = {}
    for chunk in iter_chunks(stale_node_ids):
        rows = db.execute(
            select(NodeSubscription.node_id, func.count())
            .where(
                NodeSubscription.node_id.in_(chunk),
                NodeSubscription.subscription_id != subscription.id,
            )
            .group_by(NodeSubscription.node_id)
        ).all()
        for node_id, count in rows:
            other_counts[node_id] = other_counts.get(node_id, 0) + count

    removed = 0
    for link in stale_links:
        node = db.get(Node, link.node_id)
        db.delete(link)
        if node is None or other_counts.get(link.node_id, 0) > 0:
            continue
        if (
            node.origin == NodeOrigin.manual.value
            or node.manual_override
            or _is_panel_managed(node)
        ):
            continue
        db.delete(node)
        removed += 1
    return removed


def masked_url(subscription: Subscription) -> str:
    """订阅地址的脱敏展示形式。"""
    return mask_url(subscription.url)
