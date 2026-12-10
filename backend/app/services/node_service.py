"""节点维护：查询、编辑、批量导入。"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.redaction import redact_text
from app.db.chunking import iter_chunks
from app.models.mixins import utcnow
from app.models.node import Node, NodeOrigin, ProxyProtocol
from app.models.node_subscription import NodeSubscription
from app.models.subscription import Subscription
from app.services.errors import ConflictError, NotFoundError, ValidationError
from app.services.share_link_parser import (
    ShareLinkError,
    compute_fingerprint,
    parse_subscription_content,
    validate_node_fields,
)

logger = logging.getLogger(__name__)

UNSET: Any = object()


@dataclass
class ImportOutcome:
    """批量导入分享链接的结果统计。"""

    total: int = 0
    added: int = 0
    duplicate: int = 0
    failed: int = 0
    errors: list[str] = field(default_factory=list)


@dataclass
class PanelImportOutcome:
    """面板入站同步结果。"""

    total: int = 0
    added: int = 0
    updated: int = 0
    duplicate: int = 0
    failed: int = 0
    errors: list[str] = field(default_factory=list)
    node_ids: list[int] = field(default_factory=list)


def get_node(db: Session, node_id: int) -> Node:
    node = db.get(Node, node_id)
    if node is None:
        raise NotFoundError("节点不存在")
    return node


def list_nodes(
    db: Session,
    *,
    page: int,
    page_size: int,
    keyword: str | None = None,
    protocol: str | None = None,
    enabled: bool | None = None,
    origin: str | None = None,
    subscription_id: int | None = None,
) -> tuple[list[Node], int]:
    """按条件分页查询节点，返回 (节点列表, 总数)。"""
    conditions = []
    if keyword:
        conditions.append(Node.name.ilike(f"%{keyword.strip()}%"))
    if protocol:
        conditions.append(Node.protocol == protocol)
    if enabled is not None:
        conditions.append(Node.enabled.is_(enabled))
    if origin:
        conditions.append(Node.origin == origin)
    if subscription_id is not None:
        conditions.append(
            Node.id.in_(
                select(NodeSubscription.node_id).where(NodeSubscription.subscription_id == subscription_id)
            )
        )

    count_statement = select(func.count()).select_from(Node)
    list_statement = select(Node)
    for condition in conditions:
        count_statement = count_statement.where(condition)
        list_statement = list_statement.where(condition)

    total = db.scalar(count_statement) or 0
    items = list(
        db.scalars(
            list_statement.order_by(Node.id.desc()).offset((page - 1) * page_size).limit(page_size)
        )
    )
    return items, total


def node_sources(db: Session, node_ids: list[int]) -> dict[int, list[str]]:
    """返回每个节点的提供者（订阅名称）列表。"""
    if not node_ids:
        return {}

    result: dict[int, list[str]] = {}
    # 分片绑定参数，避免节点数量超过 SQLite 的单条语句参数上限
    for chunk in iter_chunks(node_ids):
        rows = db.execute(
            select(NodeSubscription.node_id, Subscription.name)
            .join(Subscription, Subscription.id == NodeSubscription.subscription_id)
            .where(NodeSubscription.node_id.in_(chunk))
        ).all()
        for node_id, name in rows:
            result.setdefault(node_id, []).append(name)

    # 分片会打乱全局顺序，这里统一按名称排序，保证结果与不分片时一致
    for names in result.values():
        names.sort()
    return result


def _normalize_core(
    protocol: str, server: str, port: int, params: dict[str, Any] | None
) -> tuple[str, int, dict[str, Any]]:
    protocol = str(protocol or "").strip().lower()
    if protocol not in {item.value for item in ProxyProtocol}:
        raise ValidationError("不支持的协议类型")
    try:
        return validate_node_fields(protocol, server, port, params or {})
    except ShareLinkError as exc:
        raise ValidationError(exc.message) from exc


def create_node(
    db: Session,
    *,
    name: str,
    protocol: str,
    server: str,
    port: int,
    params: dict[str, Any] | None = None,
    remark: str | None = None,
    enabled: bool = True,
) -> Node:
    """创建手动节点。"""
    protocol = str(protocol or "").strip().lower()
    normalized_server, normalized_port, normalized_params = _normalize_core(protocol, server, port, params)

    node = Node(
        name=(name or "").strip() or f"{normalized_server}:{normalized_port}",
        protocol=protocol,
        server=normalized_server,
        port=normalized_port,
        params=normalized_params,
        remark=(remark or "").strip() or None,
        enabled=bool(enabled),
        enabled_override=True,
        origin=NodeOrigin.manual.value,
        manual_override=True,
        fingerprint=compute_fingerprint(protocol, normalized_server, normalized_port, normalized_params),
    )

    if db.scalar(select(Node).where(Node.fingerprint == node.fingerprint)) is not None:
        raise ConflictError("已存在相同配置的节点")

    db.add(node)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError("已存在相同配置的节点") from exc
    db.refresh(node)
    return node


def update_node(
    db: Session,
    node: Node,
    *,
    name: str | None = None,
    protocol: str | None = None,
    server: str | None = None,
    port: int | None = None,
    params: dict[str, Any] | None = None,
    remark: Any = UNSET,
    enabled: bool | None = None,
) -> Node:
    """编辑节点；编辑后该节点内容不再被订阅刷新覆盖。"""
    target_protocol = str(protocol or node.protocol).strip().lower()
    normalized_server, normalized_port, normalized_params = _normalize_core(
        target_protocol,
        server or node.server,
        port or node.port,
        dict(node.params or {}) if params is None else params,
    )

    fingerprint = compute_fingerprint(target_protocol, normalized_server, normalized_port, normalized_params)
    duplicate = db.scalar(select(Node).where(Node.fingerprint == fingerprint, Node.id != node.id))
    if duplicate is not None:
        raise ConflictError("已存在相同配置的节点")

    node.name = (name or node.name).strip() or node.name
    node.protocol = target_protocol
    node.server = normalized_server
    node.port = normalized_port
    node.params = normalized_params
    if enabled is not None:
        node.enabled = bool(enabled)
        node.enabled_override = True
    if remark is not UNSET:
        node.remark = (remark or "").strip() or None
    node.manual_override = True
    node.fingerprint = fingerprint

    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise ConflictError("已存在相同配置的节点") from exc
    db.refresh(node)
    return node


def set_node_enabled(db: Session, node: Node, enabled: bool) -> Node:
    node.enabled = bool(enabled)
    node.enabled_override = True
    db.commit()
    db.refresh(node)
    return node


def delete_node(db: Session, node: Node) -> None:
    db.delete(node)
    db.commit()


def import_share_links(db: Session, content: str, *, enabled: bool = True) -> ImportOutcome:
    """批量导入分享链接，逐行容错，不因个别失败中断整批。"""
    if not (content or "").strip():
        raise ValidationError("导入内容不能为空")

    parsed = parse_subscription_content(content)
    outcome = ImportOutcome(
        total=parsed.parsed_count + parsed.failed_count,
        duplicate=parsed.duplicate_count,
        failed=parsed.failed_count,
        errors=list(parsed.errors),
    )
    if parsed.hidden_error_count:
        outcome.errors.append(f"另有 {parsed.hidden_error_count} 行无法解析")

    if not parsed.nodes:
        return outcome

    fingerprints = [item.fingerprint for item in parsed.nodes]
    # 分片查询已存在的指纹，避免大批量导入时触碰 SQLite 参数上限
    existing: set[str] = set()
    for chunk in iter_chunks(fingerprints):
        existing.update(db.scalars(select(Node.fingerprint).where(Node.fingerprint.in_(chunk))))

    try:
        for item in parsed.nodes:
            if item.fingerprint in existing:
                outcome.duplicate += 1
                continue
            db.add(
                Node(
                    name=item.name,
                    protocol=item.protocol,
                    server=item.server,
                    port=item.port,
                    params=dict(item.params),
                    enabled=bool(enabled),
                    enabled_override=True,
                    origin=NodeOrigin.manual.value,
                    manual_override=True,
                    fingerprint=item.fingerprint,
                )
            )
            outcome.added += 1
        db.commit()
    except Exception as exc:  # noqa: BLE001 - 整批回滚，避免留下部分数据
        db.rollback()
        logger.warning("批量导入失败已回滚：%s", redact_text(str(exc))[:200])
        raise ValidationError("导入过程中出现错误，已全部回滚") from exc

    return outcome


def _panel_node_by_identity(
    db: Session, panel_id: int, inbound_id: int, client_email: str | None
) -> Node | None:
    if not client_email:
        return None
    return db.scalar(
        select(Node).where(
            Node.panel_id == panel_id,
            Node.inbound_id == inbound_id,
            Node.client_email == client_email,
        )
    )


def _legacy_panel_node(db: Session, item: Any) -> Node | None:
    """把此前手动导入的同一配置节点平滑接管为面板节点。

    旧版本导入时把面板节点写成 manual，且可能使用 IP 而不是面板域名。
    因而在指纹未命中时，再按协议、端口和除地址外的全部参数做一次保守匹配。
    """

    candidates = db.scalars(
        select(Node).where(
            Node.protocol == item.protocol,
            Node.port == item.port,
            Node.origin == NodeOrigin.manual.value,
            Node.panel_id.is_(None),
        )
    ).all()
    expected = dict(item.params)
    for candidate in candidates:
        if dict(candidate.params or {}) == expected:
            return candidate
    return None


def import_panel_nodes(
    db: Session,
    *,
    panel_id: int,
    inbound_id: int,
    links: list[Any],
) -> PanelImportOutcome:
    """同步一个入站的客户端到节点管理。

    以 ``(panel_id, inbound_id, client_email)`` 作为稳定关联键；没有 email 的旧客户端
    回退到分享链接指纹。已由用户手动编辑的已关联节点只刷新同步状态，不覆盖配置。
    """

    outcome = PanelImportOutcome()
    try:
        for link in links:
            outcome.total += 1
            parsed = parse_subscription_content(link.link)
            if not parsed.nodes:
                outcome.failed += 1
                message = parsed.errors[0] if parsed.errors else "分享链接无法解析"
                outcome.errors.append(message[:200])
                continue
            item = parsed.nodes[0]
            client_email = getattr(link, "client_email", None)
            node = _panel_node_by_identity(db, panel_id, inbound_id, client_email)
            was_linked = node is not None
            if node is None:
                node = db.scalar(select(Node).where(Node.fingerprint == item.fingerprint))
            if node is None:
                node = _legacy_panel_node(db, item)

            if node is not None and was_linked and node.manual_override:
                node.sync_state = "linked"
                node.last_synced_at = utcnow()
                outcome.duplicate += 1
                outcome.node_ids.append(node.id)
                continue

            conflict = db.scalar(
                select(Node).where(
                    Node.fingerprint == item.fingerprint,
                    Node.id != (node.id if node is not None else -1),
                )
            )
            if conflict is not None:
                if node is not None:
                    node.sync_state = "linked"
                    node.last_synced_at = utcnow()
                outcome.duplicate += 1
                if node is not None:
                    outcome.node_ids.append(node.id)
                continue

            if node is None:
                node = Node(
                    name=item.name,
                    protocol=item.protocol,
                    server=item.server,
                    port=item.port,
                    params=dict(item.params),
                    enabled=bool(getattr(link, "enabled", True)),
                    enabled_override=False,
                    origin=NodeOrigin.panel.value,
                    manual_override=False,
                    panel_id=panel_id,
                    inbound_id=inbound_id,
                    client_email=client_email,
                    sync_state="linked",
                    last_synced_at=utcnow(),
                    fingerprint=item.fingerprint,
                )
                db.add(node)
                db.flush()
                outcome.added += 1
            else:
                node.name = item.name if not node.manual_override else node.name
                node.protocol = item.protocol
                node.server = item.server
                node.port = item.port
                node.params = dict(item.params)
                if not node.enabled_override:
                    node.enabled = bool(getattr(link, "enabled", True))
                node.origin = NodeOrigin.panel.value
                node.manual_override = False
                node.panel_id = panel_id
                node.inbound_id = inbound_id
                node.client_email = client_email
                node.sync_state = "linked"
                node.last_synced_at = utcnow()
                node.fingerprint = item.fingerprint
                outcome.updated += 1
            outcome.node_ids.append(node.id)
        db.commit()
    except Exception as exc:  # noqa: BLE001 - 同步失败整批回滚，避免半更新
        db.rollback()
        logger.warning("面板节点同步失败已回滚：%s", redact_text(str(exc))[:200])
        raise ValidationError("面板节点同步失败，已全部回滚") from exc
    return outcome


def mark_panel_nodes_missing(
    db: Session,
    panel_id: int,
    keep_node_ids: set[int],
    *,
    inbound_id: int | None = None,
    exempt_inbound_ids: set[int] | None = None,
) -> int:
    """把面板中已不存在的关联节点标记为 missing，不自动删除。"""

    statement = select(Node).where(
        Node.panel_id == panel_id,
        Node.origin == NodeOrigin.panel.value,
        Node.sync_state != "orphaned",
    )
    if inbound_id is not None:
        statement = statement.where(Node.inbound_id == inbound_id)
    if exempt_inbound_ids:
        statement = statement.where(Node.inbound_id.not_in(exempt_inbound_ids))
    if keep_node_ids:
        statement = statement.where(Node.id.not_in(keep_node_ids))
    nodes = list(db.scalars(statement).all())
    for node in nodes:
        node.sync_state = "missing"
    if nodes:
        db.commit()
    return len(nodes)


def delete_missing_panel_nodes(db: Session, panel_id: int) -> int:
    """删除已明确标记为 missing 的面板节点。"""

    nodes = list(
        db.scalars(
            select(Node).where(
                Node.panel_id == panel_id,
                Node.origin == NodeOrigin.panel.value,
                Node.sync_state == "missing",
            )
        ).all()
    )
    for node in nodes:
        db.delete(node)
    if nodes:
        db.commit()
    return len(nodes)


def mark_panel_nodes_orphaned(db: Session, panel_id: int) -> int:
    """面板登记被移除后保留节点，但标记来源已失效。"""

    nodes = list(
        db.scalars(
            select(Node).where(
                Node.panel_id == panel_id,
                Node.origin == NodeOrigin.panel.value,
            )
        ).all()
    )
    for node in nodes:
        node.sync_state = "orphaned"
        node.panel_id = None
        node.inbound_id = None
    if nodes:
        db.commit()
    return len(nodes)
