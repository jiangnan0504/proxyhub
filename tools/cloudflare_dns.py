#!/usr/bin/env python3
"""Cloudflare A 记录批量查看/修改工具。

只操作 A 记录，不删除记录。默认只预览，只有 bulk-set 加 --apply 才会修改；
修改前会自动把选中的原始记录备份到 backups/。

Token 从环境变量 CLOUDFLARE_API_TOKEN 读取，也可以写入项目根目录 .env：

    CLOUDFLARE_API_TOKEN=...
    CLOUDFLARE_ZONE_NAME=example.com

示例：

    python tools/cloudflare_dns.py list --zone example.com
    python tools/cloudflare_dns.py list --zone example.com --json
    python tools/cloudflare_dns.py bulk-set --zone example.com \
        --name home.example.com --content 203.0.113.10
    python tools/cloudflare_dns.py bulk-set --zone example.com \
        --all --content 203.0.113.10 --apply

Token 建议只授权目标 Zone 的 Zone:Read、DNS:Read、DNS:Edit。
"""

from __future__ import annotations

import argparse
import fnmatch
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

API_BASE = "https://api.cloudflare.com/client/v4"
TOKEN_ENV = "CLOUDFLARE_API_TOKEN"
ZONE_ENV = "CLOUDFLARE_ZONE_NAME"
ZONE_ID_ENV = "CLOUDFLARE_ZONE_ID"
DEFAULT_ENV_FILE = Path(__file__).resolve().parents[1] / ".env"
DEFAULT_BACKUP_DIR = Path(__file__).resolve().parents[1] / "backups"
RECORD_TYPE = "A"
PER_PAGE = 100


class UsageError(RuntimeError):
    """命令行参数或前置条件不满足。"""


class CloudflareError(RuntimeError):
    """Cloudflare API 调用失败。"""


def _setup_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, OSError):
            pass


def _load_env_file(path: Path) -> None:
    if not path.is_file():
        return
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except OSError as exc:
        raise UsageError(f"读取环境文件失败：{exc}") from exc
    for raw_line in lines:
        line = raw_line.strip()
        if line.startswith("export "):
            line = line[7:].lstrip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, value)


def _parse_json(raw: bytes) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        text = raw[:500].decode("utf-8", errors="replace")
        return {"success": False, "errors": [{"message": text}]}
    if not isinstance(payload, dict):
        return {"success": False, "errors": [{"message": "Cloudflare 返回的不是 JSON 对象"}]}
    return payload


def _error_hint(status: int) -> str:
    if status == 401:
        return "（Token 无效或已过期）"
    if status == 403:
        return "（请检查 Token 的 Zone:Read / DNS:Read / DNS:Edit 权限及作用域）"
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
    return f"Cloudflare API 失败（HTTP {status}）：{detail}{_error_hint(status)}"


def _retry_after(value: str | None) -> float:
    if not value:
        return 5.0
    try:
        seconds = float(value)
    except ValueError:
        return 5.0
    return max(1.0, min(60.0, seconds))


def _request(
    method: str,
    path: str,
    token: str,
    *,
    params: dict[str, Any] | None = None,
    body: dict[str, Any] | None = None,
    timeout: float = 30.0,
    retries: int = 3,
) -> dict[str, Any]:
    query = f"?{urllib.parse.urlencode(params)}" if params else ""
    url = f"{API_BASE}{path}{query}"
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "proxyhub-cloudflare-dns/1.0",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"

    for attempt in range(retries + 1):
        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            payload = _parse_json(raw)
            if exc.code in {429, 500, 502, 503, 504} and attempt < retries:
                delay = _retry_after(exc.headers.get("Retry-After") if exc.headers else None)
                if exc.code != 429:
                    delay = min(30.0, 2.0 ** attempt)
                print(f"Cloudflare 返回 HTTP {exc.code}，{delay:.0f}s 后重试...", file=sys.stderr)
                time.sleep(delay)
                continue
            raise CloudflareError(_format_api_error(exc.code, payload)) from exc
        except urllib.error.URLError as exc:
            if attempt < retries:
                delay = min(30.0, 2.0 ** attempt)
                print(f"连接 Cloudflare 失败，{delay:.0f}s 后重试...", file=sys.stderr)
                time.sleep(delay)
                continue
            raise CloudflareError(f"无法连接 Cloudflare API：{exc.reason}") from exc

        payload = _parse_json(raw)
        if not payload.get("success", False):
            raise CloudflareError(_format_api_error(200, payload))
        return payload

    raise CloudflareError("Cloudflare API 请求失败")


def _normalize_zone_name(value: str) -> str:
    text = (value or "").strip().lower().rstrip(".")
    if not text or "." not in text:
        raise UsageError("Zone 名称格式不正确，例如 example.com")
    return text


def _normalize_record_name(value: str) -> str:
    return (value or "").strip().lower().rstrip(".")


def _normalize_content(value: str) -> str:
    try:
        return str(ipaddress.IPv4Address((value or "").strip()))
    except ipaddress.AddressValueError as exc:
        raise UsageError(f"--content 必须是 IPv4 地址：{value!r}") from exc


def _parse_bool(value: str) -> bool:
    text = (value or "").strip().lower()
    if text in {"true", "1", "yes", "on"}:
        return True
    if text in {"false", "0", "no", "off"}:
        return False
    raise argparse.ArgumentTypeError("布尔值只能是 true/false")


def resolve_zone(
    token: str,
    *,
    zone_name: str | None,
    zone_id: str | None,
    timeout: float,
) -> tuple[str, str]:
    if zone_id:
        return str(zone_id).strip(), (zone_name or str(zone_id)).strip()

    name = _normalize_zone_name(zone_name or "")
    payload = _request(
        "GET",
        "/zones",
        token,
        params={"name": name, "per_page": 50},
        timeout=timeout,
    )
    results = payload.get("result") or []
    matches = [
        item
        for item in results
        if isinstance(item, dict) and _normalize_record_name(str(item.get("name", ""))) == name
    ]
    if not matches:
        raise CloudflareError(
            f"未找到 Zone：{name}。请检查 Token 权限，或改用 --zone-id。"
        )
    if len(matches) > 1:
        raise CloudflareError(f"匹配到多个 Zone：{name}，请改用 --zone-id 明确指定。")
    zone = matches[0]
    if not zone.get("id"):
        raise CloudflareError(f"Zone {name} 缺少 id")
    return str(zone["id"]), str(zone.get("name") or name)


def list_a_records(token: str, zone_id: str, *, timeout: float) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    page = 1
    encoded_zone = urllib.parse.quote(zone_id, safe="")
    while True:
        payload = _request(
            "GET",
            f"/zones/{encoded_zone}/dns_records",
            token,
            params={"type": RECORD_TYPE, "per_page": PER_PAGE, "page": page},
            timeout=timeout,
        )
        batch = payload.get("result") or []
        if not isinstance(batch, list):
            raise CloudflareError("Cloudflare 返回的 DNS 记录格式不正确")
        records.extend(item for item in batch if isinstance(item, dict))

        info = payload.get("result_info") or {}
        total_pages = info.get("total_pages")
        if total_pages is not None:
            try:
                total = int(total_pages)
            except (TypeError, ValueError):
                total = 0
            if total <= 0 or page >= total:
                break
        elif len(batch) < PER_PAGE:
            break
        page += 1
        if page > 1000:
            raise CloudflareError("DNS 记录分页超过 1000 页，已中止")

    return sorted(
        records,
        key=lambda item: (
            str(item.get("name", "")).lower(),
            str(item.get("id", "")),
        ),
    )


def filter_records(records: list[dict[str, Any]], args: argparse.Namespace) -> list[dict[str, Any]]:
    selected = records
    if args.names:
        names = {_normalize_record_name(name) for name in args.names}
        selected = [
            item
            for item in selected
            if _normalize_record_name(str(item.get("name", ""))) in names
        ]
    if args.name_patterns:
        patterns = [pattern.lower() for pattern in args.name_patterns]
        selected = [
            item
            for item in selected
            if any(
                fnmatch.fnmatch(str(item.get("name", "")).lower(), pattern)
                for pattern in patterns
            )
        ]
    if args.proxied is not None:
        selected = [
            item for item in selected if bool(item.get("proxied")) == args.proxied
        ]
    if args.content:
        content = _normalize_content(args.content)
        selected = [item for item in selected if str(item.get("content")) == content]
    return selected


def select_bulk_records(
    records: list[dict[str, Any]], args: argparse.Namespace
) -> list[dict[str, Any]]:
    selector_count = sum(
        [
            bool(args.ids),
            bool(args.names),
            bool(args.name_patterns),
            bool(args.all),
        ]
    )
    if selector_count != 1:
        raise UsageError(
            "必须且只能指定一种范围：--id、--name、--name-pattern 或 --all"
        )

    if args.all:
        if not records:
            raise UsageError("没有可修改的 A 记录")
        return records

    if args.ids:
        by_id = {str(item.get("id")): item for item in records}
        requested = list(dict.fromkeys(str(item) for item in args.ids))
        missing = [item for item in requested if item not in by_id]
        if missing:
            raise UsageError(f"以下记录 ID 不在 A 记录列表中：{', '.join(missing)}")
        return [by_id[item] for item in requested]

    if args.names:
        names = {_normalize_record_name(name) for name in args.names}
        selected = [
            item
            for item in records
            if _normalize_record_name(str(item.get("name", ""))) in names
        ]
        found = {_normalize_record_name(str(item.get("name", ""))) for item in selected}
        missing = names - found
        if missing:
            raise UsageError(f"以下名称不存在：{', '.join(sorted(missing))}")
        return selected

    patterns = [pattern.lower() for pattern in args.name_patterns]
    selected = [
        item
        for item in records
        if any(
            fnmatch.fnmatch(str(item.get("name", "")).lower(), pattern)
            for pattern in patterns
        )
    ]
    if not selected:
        raise UsageError(f"没有 A 记录匹配：{', '.join(args.name_patterns)}")
    return selected


def build_changes(
    record: dict[str, Any], args: argparse.Namespace
) -> dict[str, Any]:
    changes: dict[str, Any] = {}
    if args.content is not None:
        content = _normalize_content(args.content)
        if str(record.get("content")) != content:
            changes["content"] = content
    if args.ttl is not None:
        try:
            current_ttl = int(record.get("ttl") or 0)
        except (TypeError, ValueError):
            current_ttl = 0
        if current_ttl != args.ttl:
            changes["ttl"] = args.ttl
    if args.proxied is not None:
        if bool(record.get("proxied")) != args.proxied:
            changes["proxied"] = args.proxied
    if args.comment is not None:
        current_comment = record.get("comment") or ""
        if current_comment != args.comment:
            changes["comment"] = args.comment

    if not changes:
        return {}

    final_proxied = changes.get("proxied", bool(record.get("proxied")))
    try:
        final_ttl = int(changes.get("ttl", record.get("ttl") or 0))
    except (TypeError, ValueError):
        final_ttl = 0
    if final_proxied:
        if "ttl" in changes and final_ttl != 1:
            raise UsageError(
                f"{record.get('name')}: 开启橙云代理时 TTL 必须为 1（Auto）"
            )
        if final_ttl != 1:
            changes["ttl"] = 1
    return changes


def _display_value(key: str, value: Any) -> str:
    if key == "ttl" and value == 1:
        return "1 (Auto)"
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def print_table(records: list[dict[str, Any]]) -> None:
    if not records:
        print("没有 A 记录。")
        return
    headers = ["ID", "Name", "Content", "Proxied", "TTL", "Comment", "Modified"]
    rows: list[list[str]] = []
    for item in records:
        comment = str(item.get("comment") or "")
        if len(comment) > 32:
            comment = comment[:31] + "…"
        modified = str(item.get("modified_on") or "")
        if len(modified) > 19:
            modified = modified[:19]
        rows.append(
            [
                str(item.get("id") or ""),
                str(item.get("name") or ""),
                str(item.get("content") or ""),
                "true" if item.get("proxied") else "false",
                str(item.get("ttl") if item.get("ttl") is not None else ""),
                comment,
                modified,
            ]
        )
    widths = [
        max(len(headers[index]), *(len(row[index]) for row in rows))
        for index in range(len(headers))
    ]
    print("  ".join(headers[index].ljust(widths[index]) for index in range(len(headers))))
    print("  ".join("-" * width for width in widths))
    for row in rows:
        print("  ".join(row[index].ljust(widths[index]) for index in range(len(headers))))


def print_changes(items: list[tuple[dict[str, Any], dict[str, Any]]]) -> None:
    for record, changes in items:
        print(f"- {record.get('name')}  id={record.get('id')}")
        for key, new_value in changes.items():
            old_value = record.get(key)
            print(
                f"    {key}: {_display_value(key, old_value)}"
                f" -> {_display_value(key, new_value)}"
            )


def _default_backup_path() -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return DEFAULT_BACKUP_DIR / f"cloudflare-a-records-{stamp}.json"


def write_backup(
    records: list[dict[str, Any]],
    path: Path,
    *,
    zone_id: str,
    zone_name: str,
) -> Path:
    path = path.expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "zone_id": zone_id,
        "zone_name": zone_name,
        "records": records,
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def apply_changes(
    token: str,
    zone_id: str,
    items: list[tuple[dict[str, Any], dict[str, Any]]],
    *,
    timeout: float,
) -> list[tuple[dict[str, Any], str]]:
    failures: list[tuple[dict[str, Any], str]] = []
    encoded_zone = urllib.parse.quote(zone_id, safe="")
    total = len(items)
    for index, (record, changes) in enumerate(items, start=1):
        name = record.get("name") or record.get("id")
        print(f"[{index}/{total}] 更新 {name} ...", flush=True)
        encoded_record = urllib.parse.quote(str(record.get("id")), safe="")
        try:
            _request(
                "PATCH",
                f"/zones/{encoded_zone}/dns_records/{encoded_record}",
                token,
                body=changes,
                timeout=timeout,
            )
            print("  成功")
        except CloudflareError as exc:
            print(f"  失败：{exc}", file=sys.stderr)
            failures.append((record, str(exc)))
        if index < total:
            time.sleep(0.25)
    return failures


def cmd_list(
    token: str,
    zone_id: str,
    zone_name: str,
    args: argparse.Namespace,
) -> int:
    records = list_a_records(token, zone_id, timeout=args.timeout)
    selected = filter_records(records, args)
    if args.json:
        print(
            json.dumps(
                {
                    "zone_id": zone_id,
                    "zone_name": zone_name,
                    "count": len(selected),
                    "records": selected,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    print(f"Zone: {zone_name} ({zone_id})")
    print(f"A 记录：{len(selected)} 条")
    print_table(selected)
    return 0


def cmd_bulk_set(
    token: str,
    zone_id: str,
    zone_name: str,
    args: argparse.Namespace,
) -> int:
    if args.ttl is not None and not (args.ttl == 1 or 60 <= args.ttl <= 86400):
        raise UsageError("TTL 必须是 1（Auto）或 60 到 86400 秒")
    if not any(
        value is not None
        for value in (args.content, args.ttl, args.proxied, args.comment)
    ):
        raise UsageError("至少提供一个修改项：--content、--ttl、--proxied 或 --comment")

    records = list_a_records(token, zone_id, timeout=args.timeout)
    selected = select_bulk_records(records, args)
    items: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for record in selected:
        changes = build_changes(record, args)
        if changes:
            items.append((record, changes))

    print(f"Zone: {zone_name} ({zone_id})")
    if not items:
        print("没有需要修改的 A 记录。")
        return 0

    print(f"准备修改 {len(items)} 条 A 记录：")
    print_changes(items)
    if not args.apply:
        print("DRY RUN：未修改任何记录。确认后加 --apply 执行。")
        return 0

    if not args.yes:
        if not sys.stdin.isatty():
            raise UsageError("非交互环境执行修改必须加 --yes")
        try:
            answer = input(f"确认修改以上 {len(items)} 条 A 记录？输入 APPLY 继续：")
        except EOFError as exc:
            raise UsageError("未收到确认，已取消") from exc
        if answer.strip() != "APPLY":
            print("已取消。")
            return 1

    backup_path = write_backup(
        [record for record, _ in items],
        args.backup or _default_backup_path(),
        zone_id=zone_id,
        zone_name=zone_name,
    )
    print(f"已备份原记录到：{backup_path}")
    failures = apply_changes(token, zone_id, items, timeout=args.timeout)
    success = len(items) - len(failures)
    print(f"完成：成功 {success} 条，失败 {len(failures)} 条。")
    if failures:
        for record, error in failures:
            print(f"  - {record.get('name')}: {error}", file=sys.stderr)
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--zone", help="Zone 名称，例如 example.com")
    common.add_argument("--zone-id", help="Zone ID；与 --zone 二选一")
    common.add_argument("--timeout", type=float, default=30.0, help="单次 API 超时秒数")
    common.add_argument(
        "--env-file",
        type=Path,
        default=DEFAULT_ENV_FILE,
        help="读取 CLOUDFLARE_API_TOKEN 的 .env 文件",
    )

    parser = argparse.ArgumentParser(
        description="Cloudflare A 记录批量查看/修改工具（默认只读/预览）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例：\n"
            "  python tools/cloudflare_dns.py list --zone example.com\n"
            "  python tools/cloudflare_dns.py list --zone example.com --json\n"
            "  python tools/cloudflare_dns.py bulk-set --zone example.com "
            "--name home.example.com --content 203.0.113.10\n"
            "  python tools/cloudflare_dns.py bulk-set --zone example.com "
            "--all --content 203.0.113.10 --apply\n"
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser(
        "list", parents=[common], help="查看 A 记录"
    )
    list_parser.add_argument(
        "--name", dest="names", action="append", help="精确名称，可重复"
    )
    list_parser.add_argument(
        "--name-pattern", dest="name_patterns", action="append", help="名称 glob，可重复"
    )
    list_parser.add_argument("--content", help="按 IPv4 内容筛选")
    list_parser.add_argument("--proxied", type=_parse_bool, help="按橙云状态筛选")
    list_parser.add_argument("--json", action="store_true", help="输出 JSON")

    bulk_parser = subparsers.add_parser(
        "bulk-set",
        parents=[common],
        help="批量修改 A 记录（默认 dry-run）",
    )
    bulk_parser.add_argument(
        "--id", dest="ids", action="append", help="记录 ID，可重复"
    )
    bulk_parser.add_argument(
        "--name", dest="names", action="append", help="精确名称，可重复"
    )
    bulk_parser.add_argument(
        "--name-pattern", dest="name_patterns", action="append", help="名称 glob，可重复"
    )
    bulk_parser.add_argument("--all", action="store_true", help="明确选择所有 A 记录")
    bulk_parser.add_argument("--content", help="新的 IPv4 地址")
    bulk_parser.add_argument("--ttl", type=int, help="TTL：1（Auto）或 60-86400")
    bulk_parser.add_argument("--proxied", type=_parse_bool, help="橙云代理 true/false")
    bulk_parser.add_argument("--comment", help="记录备注；传空字符串可清空")
    bulk_parser.add_argument(
        "--apply", action="store_true", help="真正执行修改；默认只预览"
    )
    bulk_parser.add_argument(
        "--yes", action="store_true", help="跳过 APPLY 确认，供自动化使用"
    )
    bulk_parser.add_argument(
        "--backup", type=Path, help="修改前备份路径；默认 backups/cloudflare-a-records-*.json"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    _setup_output()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        _load_env_file(args.env_file)
        token = os.environ.get(TOKEN_ENV, "").strip()
        if not token:
            raise UsageError(
                f"缺少 {TOKEN_ENV}。请设置环境变量，或写入 {args.env_file}"
            )

        cli_zone = (args.zone or "").strip()
        cli_zone_id = (args.zone_id or "").strip()
        if cli_zone and cli_zone_id:
            raise UsageError("--zone 与 --zone-id 只能二选一")
        if cli_zone:
            zone_name_arg: str | None = cli_zone
            zone_id_arg: str | None = None
        elif cli_zone_id:
            zone_name_arg = None
            zone_id_arg = cli_zone_id
        else:
            zone_name_arg = os.environ.get(ZONE_ENV, "").strip() or None
            zone_id_arg = os.environ.get(ZONE_ID_ENV, "").strip() or None
            if zone_name_arg and zone_id_arg:
                raise UsageError(
                    f"{ZONE_ENV} 与 {ZONE_ID_ENV} 只能设置一个"
                )
        if not zone_name_arg and not zone_id_arg:
            raise UsageError(
                "请用 --zone 或 --zone-id 指定域名/Zone，或设置对应环境变量"
            )

        zone_id, zone_name = resolve_zone(
            token,
            zone_name=zone_name_arg,
            zone_id=zone_id_arg,
            timeout=args.timeout,
        )
        if args.command == "list":
            return cmd_list(token, zone_id, zone_name, args)
        if args.command == "bulk-set":
            return cmd_bulk_set(token, zone_id, zone_name, args)
        raise UsageError(f"未知命令：{args.command}")
    except KeyboardInterrupt:
        print("已中断。", file=sys.stderr)
        return 130
    except (UsageError, CloudflareError, OSError, ValueError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
