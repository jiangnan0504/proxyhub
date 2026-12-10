"""Cloudflare A 记录管理服务。

范围与安全约束：

* 只查询/修改 ``type=A``，只操作连接配置中保存的单个 Zone；
* 删除 DNS 记录不在本模块能力范围内；
* API Token 只从加密列读取，不写日志、不回显；
* 批量修改必须先调用预览，执行时携带预览令牌；记录在此期间发生变化会被拒绝；
* 为了兼容现有部署，HTTP 调用继续使用标准库 ``urllib``，不新增第三方依赖。
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.redaction import redact_text
from app.models.cloudflare_connection import CloudflareConnection, CloudflareOperation
from app.models.mixins import utcnow
from app.services.errors import ConflictError, NotFoundError, ServiceError, ValidationError

logger = logging.getLogger(__name__)

CONNECTION_ID = 1
RECORD_TYPE = "A"
PER_PAGE = 100
MAX_FETCH_PAGES = 50
_DNS_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


class CloudflareApiError(ServiceError):
    """Cloudflare API 调用失败（错误信息已脱敏）。"""

    status_code = 502
    code = "cloudflare_error"


def _api_error_hint(status: int) -> str:
    if status == 401:
        return "（Token 无效或已过期）"
    if status == 403:
        return "（请检查 Token 的 Zone:Read、DNS:Read、DNS:Edit 权限及作用域）"
    if status == 404:
        return "（Zone 或记录不存在）"
    if status == 429:
        return "（请求过于频繁，已自动重试）"
    return ""


def _format_api_error(status: int, payload: dict[str, Any]) -> str:
    messages: list[str] = []
    errors = payload.get("errors") or []
    if isinstance(errors, list):
        for item in errors:
            if isinstance(item, dict):
                code = item.get("code")
                message = item.get("message") or item.get("error") or ""
                if code is not None and message:
                    messages.append(f"{code}: {message}")
                elif message:
                    messages.append(str(message))
            elif item:
                messages.append(str(item))
    detail = "；".join(messages) or "未知错误"
    return redact_text(
        f"Cloudflare API 失败（HTTP {status}）：{detail}{_api_error_hint(status)}"
    )


def _parse_json(raw: bytes) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"success": False, "errors": [{"message": raw[:300].decode("utf-8", "replace")}]}
    if not isinstance(payload, dict):
        return {"success": False, "errors": [{"message": "Cloudflare 返回的不是 JSON 对象"}]}
    return payload


def _retry_after(value: str | None) -> float:
    if not value:
        return 5.0
    try:
        seconds = float(value)
    except ValueError:
        return 5.0
    return max(1.0, min(60.0, seconds))


class CloudflareClient:
    """最小 Cloudflare API 客户端；Token 仅放在请求头中。"""

    def __init__(self, base_url: str, timeout: float) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        token: str,
        *,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        retries: int = 3,
    ) -> dict[str, Any]:
        query = f"?{urllib.parse.urlencode(params)}" if params else ""
        url = f"{self.base_url}{path}{query}"
        data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "User-Agent": "proxyhub-cloudflare/1.0",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"

        for attempt in range(retries + 1):
            request = urllib.request.Request(url, data=data, method=method, headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    raw = response.read()
            except urllib.error.HTTPError as exc:
                raw = exc.read()
                payload = _parse_json(raw)
                if exc.code in {429, 500, 502, 503, 504} and attempt < retries:
                    delay = (
                        _retry_after(exc.headers.get("Retry-After") if exc.headers else None)
                        if exc.code == 429
                        else min(30.0, 2.0 ** attempt)
                    )
                    logger.warning("Cloudflare 返回 HTTP %s，%.0f 秒后重试", exc.code, delay)
                    time.sleep(delay)
                    continue
                raise CloudflareApiError(_format_api_error(exc.code, payload)) from exc
            except urllib.error.URLError as exc:
                if attempt < retries:
                    delay = min(30.0, 2.0 ** attempt)
                    logger.warning("连接 Cloudflare 失败，%.0f 秒后重试", delay)
                    time.sleep(delay)
                    continue
                raise CloudflareApiError(
                    redact_text(f"无法连接 Cloudflare API：{exc.reason}")
                ) from exc

            payload = _parse_json(raw)
            if not payload.get("success", False):
                raise CloudflareApiError(_format_api_error(200, payload))
            return payload

        raise CloudflareApiError("Cloudflare API 请求失败")


def normalize_zone_name(value: str) -> str:
    text = (value or "").strip().lower().rstrip(".")
    if not text or "." not in text:
        raise ValidationError("Zone 名称格式不正确")
    return text


def get_connection(db: Session) -> CloudflareConnection | None:
    return db.get(CloudflareConnection, CONNECTION_ID)


def _require_connection(db: Session) -> CloudflareConnection:
    connection = get_connection(db)
    if connection is None:
        raise ValidationError("请先配置 Cloudflare API Token")
    return connection


def _require_token(connection: CloudflareConnection) -> str:
    token = (connection.api_token or "").strip()
    if not token:
        raise ValidationError("请先配置 Cloudflare API Token")
    return token


def save_token(db: Session, *, token: str, zone_name: str) -> CloudflareConnection:
    connection = get_connection(db)
    if connection is None:
        connection = CloudflareConnection(id=CONNECTION_ID, zone_name=zone_name)
        db.add(connection)
    connection.zone_name = zone_name
    connection.api_token = token.strip()
    # 轮换 Token 后旧的 Zone ID 可能属于另一个账号，必须重新校验。
    connection.zone_id = None
    connection.verified_at = None
    connection.last_error = None
    db.commit()
    db.refresh(connection)
    logger.info("Cloudflare API Token 已保存：zone=%s", connection.zone_name)
    return connection


def delete_connection(db: Session) -> None:
    connection = get_connection(db)
    if connection is not None:
        db.delete(connection)
        db.commit()
        logger.info("Cloudflare 连接配置已删除")


def _lookup_zone(
    client: CloudflareClient, token: str, zone_name: str
) -> dict[str, Any]:
    payload = client.request(
        "GET", "/zones", token, params={"name": zone_name, "per_page": 50}
    )
    results = payload.get("result") or []
    matches = [
        item
        for item in results
        if isinstance(item, dict)
        and normalize_zone_name(str(item.get("name", ""))) == zone_name
    ]
    if not matches:
        raise ValidationError(
            f"未找到 Zone：{zone_name}。请检查 Token 的 Zone:Read 权限与账号作用域"
        )
    if len(matches) > 1:
        raise ValidationError(f"匹配到多个同名 Zone：{zone_name}")
    zone = matches[0]
    if not zone.get("id"):
        raise ValidationError(f"Zone {zone_name} 缺少 ID")
    return zone


def verify_connection(
    db: Session,
    connection: CloudflareConnection,
    client: CloudflareClient,
    settings: Settings,
) -> CloudflareConnection:
    token = _require_token(connection)
    zone_name = normalize_zone_name(connection.zone_name)
    try:
        zone = _lookup_zone(client, token, zone_name)
    except ServiceError as exc:
        connection.last_error = redact_text(exc.message)
        connection.verified_at = None
        db.commit()
        raise

    connection.zone_name = zone_name
    connection.zone_id = str(zone["id"])
    connection.verified_at = utcnow()
    connection.last_error = None
    db.commit()
    db.refresh(connection)
    return connection


def _ensure_zone_id(
    db: Session,
    connection: CloudflareConnection,
    client: CloudflareClient,
    settings: Settings,
) -> str:
    if connection.zone_id:
        return connection.zone_id
    verified = verify_connection(db, connection, client, settings)
    if not verified.zone_id:
        raise CloudflareApiError("Cloudflare 未返回 Zone ID")
    return verified.zone_id


def _fetch_a_records(
    connection: CloudflareConnection,
    client: CloudflareClient,
    settings: Settings,
    db: Session,
) -> list[dict[str, Any]]:
    token = _require_token(connection)
    zone_id = _ensure_zone_id(db, connection, client, settings)
    encoded_zone = urllib.parse.quote(zone_id, safe="")
    records: list[dict[str, Any]] = []
    page = 1
    while page <= MAX_FETCH_PAGES:
        payload = client.request(
            "GET",
            f"/zones/{encoded_zone}/dns_records",
            token,
            params={"type": RECORD_TYPE, "per_page": PER_PAGE, "page": page},
        )
        batch = payload.get("result") or []
        if not isinstance(batch, list):
            raise CloudflareApiError("Cloudflare 返回的 A 记录列表格式不正确")
        for item in batch:
            if isinstance(item, dict) and str(item.get("type", "")).upper() == RECORD_TYPE:
                records.append(item)
        result_info = payload.get("result_info") or {}
        total_pages = int(result_info.get("total_pages") or 1)
        if page >= total_pages or not batch:
            break
        page += 1
    return records


def list_records(
    db: Session,
    client: CloudflareClient,
    settings: Settings,
    *,
    page: int,
    page_size: int,
    name: str | None = None,
    content: str | None = None,
    proxied: bool | None = None,
) -> tuple[list[dict[str, Any]], int]:
    connection = _require_connection(db)
    records = _fetch_a_records(connection, client, settings, db)
    name_filter = (name or "").strip().lower()
    content_filter = (content or "").strip()
    filtered: list[dict[str, Any]] = []
    for item in records:
        item_name = str(item.get("name", ""))
        item_content = str(item.get("content", ""))
        if name_filter and name_filter not in item_name.lower():
            continue
        if content_filter and content_filter not in item_content:
            continue
        if proxied is not None and bool(item.get("proxied")) != proxied:
            continue
        filtered.append(item)
    filtered.sort(key=lambda item: (str(item.get("name", "")).lower(), str(item.get("id", ""))))
    start = (page - 1) * page_size
    return filtered[start : start + page_size], len(filtered)


def _find_a_record(
    db: Session,
    client: CloudflareClient,
    settings: Settings,
    record_id: str,
) -> tuple[CloudflareConnection, dict[str, Any]]:
    connection = _require_connection(db)
    records = _fetch_a_records(connection, client, settings, db)
    for item in records:
        if str(item.get("id")) == record_id:
            return connection, item
    raise NotFoundError("A 记录不存在或已被删除")


def _record_snapshot(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(record.get("id", "")),
        "name": str(record.get("name", "")),
        "type": RECORD_TYPE,
        "content": str(record.get("content", "")),
        "ttl": int(record.get("ttl") or 1),
        "proxied": bool(record.get("proxied")),
        "comment": _comment_value(record.get("comment")),
        "modified_on": record.get("modified_on"),
    }


def _normalize_record_name(value: str, zone_name: str) -> str:
    name = (value or "").strip().lower().rstrip(".")
    if name in {"", "@"}:
        return zone_name
    if name == zone_name:
        return zone_name
    if name == "*":
        return f"*.{zone_name}"
    if "." not in name:
        name = f"{name}.{zone_name}"
    suffix = f".{zone_name}"
    if not name.endswith(suffix):
        raise ValidationError(
            f"记录名称必须位于 Zone {zone_name} 下，或填写 @ 表示根域"
        )
    prefix = name[: -len(suffix)]
    labels = prefix.split(".")
    for label in labels:
        if label == "*":
            continue
        if not _DNS_LABEL_RE.fullmatch(label):
            raise ValidationError(f"记录名称包含非法字符：{name}")
    return name


def _record_operation(
    db: Session,
    *,
    action: str,
    status: str,
    zone_name: str,
    details: list[dict[str, Any]],
    success_count: int,
    failed_count: int,
    error: str | None = None,
) -> CloudflareOperation:
    operation = CloudflareOperation(
        action=action,
        status=status,
        zone_name=zone_name,
        record_count=1,
        success_count=success_count,
        failed_count=failed_count,
        details=details,
        error=error,
        created_at=utcnow(),
    )
    db.add(operation)
    db.commit()
    db.refresh(operation)
    return operation


def create_a_record(
    db: Session,
    client: CloudflareClient,
    settings: Settings,
    *,
    name: str,
    content: str,
    ttl: int | None,
    proxied: bool,
    comment: str | None,
) -> tuple[dict[str, Any], CloudflareOperation]:
    connection = _require_connection(db)
    token = _require_token(connection)
    zone_id = _ensure_zone_id(db, connection, client, settings)
    zone_name = connection.zone_name
    record_name = _normalize_record_name(name, zone_name)
    record_content = _normalize_content(content)
    record_ttl = 1 if proxied and ttl is None else (ttl if ttl is not None else 600)
    record_ttl = _validate_ttl(record_ttl)
    if proxied and record_ttl != 1:
        raise ValidationError("开启橙云代理时 TTL 必须为 1（Auto）")

    body: dict[str, Any] = {
        "type": RECORD_TYPE,
        "name": record_name,
        "content": record_content,
        "ttl": record_ttl,
        "proxied": proxied,
    }
    if comment:
        body["comment"] = comment

    encoded_zone = urllib.parse.quote(zone_id, safe="")
    try:
        payload = client.request(
            "POST", f"/zones/{encoded_zone}/dns_records", token, body=body
        )
        result = payload.get("result")
        if not isinstance(result, dict) or not result.get("id"):
            raise CloudflareApiError("Cloudflare 未返回新记录的 ID")
    except ServiceError as exc:
        _record_operation(
            db,
            action="create",
            status="failed",
            zone_name=zone_name,
            details=[
                {
                    "id": None,
                    "name": record_name,
                    "status": "failed",
                    "after": body,
                    "error": redact_text(exc.message),
                }
            ],
            success_count=0,
            failed_count=1,
            error=redact_text(exc.message),
        )
        raise
    except Exception as exc:  # noqa: BLE001 - 记录失败审计后统一转成 API 错误
        message = redact_text(str(exc))
        _record_operation(
            db,
            action="create",
            status="failed",
            zone_name=zone_name,
            details=[
                {
                    "id": None,
                    "name": record_name,
                    "status": "failed",
                    "after": body,
                    "error": message,
                }
            ],
            success_count=0,
            failed_count=1,
            error=message,
        )
        raise CloudflareApiError(message) from exc

    snapshot = _record_snapshot(result)
    operation = _record_operation(
        db,
        action="create",
        status="success",
        zone_name=zone_name,
        details=[
            {
                "id": snapshot["id"],
                "name": snapshot["name"],
                "status": "success",
                "after": snapshot,
            }
        ],
        success_count=1,
        failed_count=0,
    )
    return result, operation


def preview_delete(
    db: Session,
    client: CloudflareClient,
    settings: Settings,
    *,
    record_id: str,
) -> dict[str, Any]:
    connection, record = _find_a_record(db, client, settings, record_id)
    snapshot = _record_snapshot(record)
    return {
        "preview_token": _preview_token(
            str(connection.zone_id or ""), [{"delete": snapshot}]
        ),
        "zone_name": connection.zone_name,
        "record": snapshot,
    }


def delete_a_record(
    db: Session,
    client: CloudflareClient,
    settings: Settings,
    *,
    record_id: str,
    preview_token: str,
    confirm: bool,
) -> tuple[CloudflareOperation, dict[str, Any]]:
    if not confirm:
        raise ValidationError("删除前必须二次确认")

    connection, record = _find_a_record(db, client, settings, record_id)
    snapshot = _record_snapshot(record)
    expected_token = _preview_token(
        str(connection.zone_id or ""), [{"delete": snapshot}]
    )
    if expected_token != preview_token:
        raise ConflictError("A 记录在预览后发生了变化，请重新读取后再删除")

    token = _require_token(connection)
    zone_name = connection.zone_name
    encoded_zone = urllib.parse.quote(str(connection.zone_id or ""), safe="")
    encoded_record = urllib.parse.quote(record_id, safe="")
    try:
        client.request(
            "DELETE",
            f"/zones/{encoded_zone}/dns_records/{encoded_record}",
            token,
        )
    except ServiceError as exc:
        message = redact_text(exc.message)
        _record_operation(
            db,
            action="delete",
            status="failed",
            zone_name=zone_name,
            details=[
                {
                    "id": snapshot["id"],
                    "name": snapshot["name"],
                    "status": "failed",
                    "before": snapshot,
                    "error": message,
                }
            ],
            success_count=0,
            failed_count=1,
            error=message,
        )
        raise
    except Exception as exc:  # noqa: BLE001
        message = redact_text(str(exc))
        _record_operation(
            db,
            action="delete",
            status="failed",
            zone_name=zone_name,
            details=[
                {
                    "id": snapshot["id"],
                    "name": snapshot["name"],
                    "status": "failed",
                    "before": snapshot,
                    "error": message,
                }
            ],
            success_count=0,
            failed_count=1,
            error=message,
        )
        raise CloudflareApiError(message) from exc

    operation = _record_operation(
        db,
        action="delete",
        status="success",
        zone_name=zone_name,
        details=[
            {
                "id": snapshot["id"],
                "name": snapshot["name"],
                "status": "success",
                "before": snapshot,
            }
        ],
        success_count=1,
        failed_count=0,
    )
    return operation, snapshot


def _normalize_content(value: str) -> str:
    try:
        return str(ipaddress.IPv4Address(value.strip()))
    except ipaddress.AddressValueError as exc:
        raise ValidationError(f"不是合法的 IPv4 地址：{value}") from exc


def _validate_ttl(value: int) -> int:
    ttl = int(value)
    if ttl != 1 and not 60 <= ttl <= 86400:
        raise ValidationError("TTL 只能为 1（Auto）或 60 ~ 86400 秒")
    return ttl


def _comment_value(value: Any) -> str:
    return str(value or "")


def _build_record_changes(
    record: dict[str, Any], changes: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    content_before = str(record.get("content", ""))
    ttl_before = _validate_ttl(int(record.get("ttl") or 1))
    proxied_before = bool(record.get("proxied"))
    comment_before = _comment_value(record.get("comment"))

    content_after = content_before
    ttl_after = ttl_before
    proxied_after = proxied_before
    comment_after = comment_before
    applied: dict[str, Any] = {}

    if changes.get("content") is not None:
        content_after = _normalize_content(str(changes["content"]))
        if content_after != content_before:
            applied["content"] = content_after
    if changes.get("ttl") is not None:
        ttl_after = _validate_ttl(int(changes["ttl"]))
        if ttl_after != ttl_before:
            applied["ttl"] = ttl_after
    if changes.get("proxied") is not None:
        proxied_after = bool(changes["proxied"])
        if proxied_after != proxied_before:
            applied["proxied"] = proxied_after
    if changes.get("comment") is not None:
        comment_after = _comment_value(changes["comment"])
        if comment_after != comment_before:
            applied["comment"] = comment_after

    if applied and proxied_after:
        if changes.get("ttl") is not None and ttl_after != 1:
            raise ValidationError(
                f"{record.get('name')}: 开启橙云代理时 TTL 必须为 1（Auto）"
            )
        if ttl_after != 1:
            ttl_after = 1
            applied["ttl"] = 1

    before = {
        "content": content_before,
        "ttl": ttl_before,
        "proxied": proxied_before,
        "comment": comment_before,
    }
    after = {
        "content": content_after,
        "ttl": ttl_after,
        "proxied": proxied_after,
        "comment": comment_after,
    }
    return applied, {"before": before, "after": after}


def _preview_token(zone_id: str, payload: list[dict[str, Any]]) -> str:
    canonical = json.dumps(
        {"zone_id": zone_id, "items": payload}, sort_keys=True, ensure_ascii=False
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_preview(
    db: Session,
    client: CloudflareClient,
    settings: Settings,
    *,
    record_ids: list[str],
    changes: dict[str, Any],
) -> dict[str, Any]:
    connection = _require_connection(db)
    records = _fetch_a_records(connection, client, settings, db)
    by_id = {str(item.get("id")): item for item in records}
    missing = [item for item in record_ids if item not in by_id]
    if missing:
        raise ValidationError(
            "以下记录不在当前 A 记录列表中：" + ", ".join(missing[:10])
        )

    items: list[dict[str, Any]] = []
    token_payload: list[dict[str, Any]] = []
    unchanged = 0
    for record_id in record_ids:
        record = by_id[record_id]
        applied, values = _build_record_changes(record, changes)
        if not applied:
            unchanged += 1
            continue
        before = values["before"]
        after = values["after"]
        items.append(
            {
                "id": record_id,
                "name": str(record.get("name", "")),
                "changes": sorted(applied),
                "content_before": before["content"],
                "content_after": after["content"],
                "ttl_before": before["ttl"],
                "ttl_after": after["ttl"],
                "proxied_before": before["proxied"],
                "proxied_after": after["proxied"],
                "comment_before": before["comment"] or None,
                "comment_after": after["comment"] or None,
            }
        )
        token_payload.append(
            {"id": record_id, "changes": applied, "before": values["before"]}
        )

    if not items:
        raise ValidationError("没有需要修改的记录：所选记录与目标值一致")

    zone_id = str(connection.zone_id or "")
    return {
        "preview_token": _preview_token(zone_id, token_payload),
        "zone_name": connection.zone_name,
        "total_selected": len(record_ids),
        "changed_count": len(items),
        "unchanged_count": unchanged,
        "items": items,
    }


def apply_changes(
    db: Session,
    client: CloudflareClient,
    settings: Settings,
    *,
    record_ids: list[str],
    changes: dict[str, Any],
    preview_token: str,
    confirm: bool,
) -> tuple[CloudflareOperation, list[dict[str, Any]]]:
    if not confirm:
        raise ValidationError("执行修改前必须二次确认")

    connection = _require_connection(db)
    preview = build_preview(
        db, client, settings, record_ids=record_ids, changes=changes
    )
    if preview["preview_token"] != preview_token:
        raise ConflictError("A 记录在预览后发生了变化，请重新预览并确认")

    token = _require_token(connection)
    zone_id = str(connection.zone_id or "")
    encoded_zone = urllib.parse.quote(zone_id, safe="")
    results: list[dict[str, Any]] = []
    success_count = 0
    failed_count = 0

    for item in preview["items"]:
        record_id = item["id"]
        body = {
            "content": item["content_after"],
            "ttl": item["ttl_after"],
            "proxied": item["proxied_after"],
            "comment": item["comment_after"] or "",
        }
        try:
            encoded_record = urllib.parse.quote(record_id, safe="")
            client.request(
                "PATCH",
                f"/zones/{encoded_zone}/dns_records/{encoded_record}",
                token,
                body=body,
            )
            status = "success"
            error = None
            success_count += 1
        except ServiceError as exc:
            status = "failed"
            error = redact_text(exc.message)
            failed_count += 1
            logger.warning("Cloudflare 更新 A 记录失败：id=%s", record_id)
        except Exception as exc:  # noqa: BLE001 - 单条失败不应中断整批
            status = "failed"
            error = redact_text(str(exc))
            failed_count += 1
            logger.exception("Cloudflare 更新 A 记录异常：id=%s", record_id)
        results.append(
            {
                "id": record_id,
                "name": item["name"],
                "status": status,
                "error": error,
                "before": {
                    "content": item["content_before"],
                    "ttl": item["ttl_before"],
                    "proxied": item["proxied_before"],
                    "comment": item["comment_before"],
                },
                "after": {
                    "content": item["content_after"],
                    "ttl": item["ttl_after"],
                    "proxied": item["proxied_after"],
                    "comment": item["comment_after"],
                },
            }
        )

    if failed_count == 0:
        status = "success"
    elif success_count == 0:
        status = "failed"
    else:
        status = "partial"

    operation = CloudflareOperation(
        action="apply",
        status=status,
        zone_name=connection.zone_name,
        record_count=len(record_ids),
        success_count=success_count,
        failed_count=failed_count,
        details=results,
        error=None,
        created_at=utcnow(),
    )
    db.add(operation)
    db.commit()
    db.refresh(operation)
    return operation, results


def list_operations(db: Session, *, limit: int = 20) -> list[CloudflareOperation]:
    return (
        db.query(CloudflareOperation)
        .order_by(CloudflareOperation.created_at.desc(), CloudflareOperation.id.desc())
        .limit(limit)
        .all()
    )
