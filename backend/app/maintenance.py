"""备份与恢复的受保护维护命令（第四阶段 C）。

为什么要有独立命令：
    数据库文件与配置目录的替换不是天然的整体原子操作。Web 进程里既可能有
    正在执行的管理请求，也有订阅自动刷新的后台线程；仅靠进程内锁无法证明
    "此刻没有任何数据库连接"。因此提供一个需要显式执行的维护命令，
    让运维可以在**后端进程已停止**的情况下完成恢复。

推荐流程（Docker）：

    docker compose stop backend
    docker compose run --rm backend python -m app.maintenance list
    docker compose run --rm backend python -m app.maintenance verify <名称>
    docker compose run --rm backend python -m app.maintenance restore <名称> --yes
    docker compose start backend

命令本身仍然会取维护锁、创建还原前备份、在临时目录解包校验、逐项验证后才替换，
并在失败时回滚：即使有人在后端运行时误用了该命令，也不会静默产生"半成功"的恢复。

安全：命令输出的都是元信息与脱敏摘要，不会打印订阅地址、节点凭据或密钥。
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from app.core.config import get_settings
from app.core.logging import configure_logging
from app.services import backup_service
from app.services.errors import ServiceError

PROGRAM = "python -m app.maintenance"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROGRAM,
        description="ProxyHub 本地备份与恢复维护命令（敏感数据，请在被控环境中执行）",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("list", help="列出备份目录中的备份")
    subparsers.add_parser("operations", help="显示备份与恢复的审计记录")

    create = subparsers.add_parser("backup", help="立即创建一份备份")
    create.add_argument("--reason", default="维护命令创建", help="写入审计日志的原因说明")

    verify = subparsers.add_parser("verify", help="校验一份备份（不修改任何数据）")
    verify.add_argument("name", help="备份文件名")

    restore = subparsers.add_parser("restore", help="恢复一份备份（受保护的维护流程）")
    restore.add_argument("name", help="备份文件名")
    restore.add_argument(
        "--yes", action="store_true", help="确认执行恢复；缺少该参数时只做校验并退出"
    )
    restore.add_argument(
        "--skip-pre-restore-backup",
        action="store_true",
        help="跳过还原前备份（不建议：会让回滚失去依据）",
    )
    restore.add_argument("--reason", default="维护命令恢复", help="写入审计日志的原因说明")

    subparsers.add_parser("prune", help="按保留策略清理旧备份")
    return parser


def _print_json(payload: object) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2, default=str))


def _list_backups() -> int:
    settings = get_settings()
    infos = backup_service.list_backups(settings)
    _print_json(
        {
            "backup_dir": str(settings.backup_dir),
            "retention_count": settings.backup_retention_count,
            "count": len(infos),
            "items": [
                {
                    "name": info.name,
                    "created_at": info.created_at.isoformat(),
                    "size_bytes": info.size_bytes,
                    "file_count": info.file_count,
                    "database_revision": info.database_revision,
                    "has_config": info.has_config,
                    "contains_plaintext_credentials": info.contains_plaintext_credentials,
                    "manifest_present": info.manifest_present,
                }
                for info in infos
            ],
        }
    )
    return 0


def _operations() -> int:
    settings = get_settings()
    _print_json(
        {
            "log_name": backup_service.OPERATIONS_LOG_NAME,
            "items": backup_service.read_operations(settings),
        }
    )
    return 0


def _create_backup(reason: str) -> int:
    settings = get_settings()
    result = backup_service.create_backup(settings, trigger="manual", reason=reason)
    _print_json(
        {
            "name": result.name,
            "created_at": result.created_at.isoformat(),
            "size_bytes": result.size_bytes,
            "file_count": result.file_count,
            "database_revision": result.database_revision,
            "node_count": result.node_count,
            "subscription_count": result.subscription_count,
            "encrypted_field_count": result.encrypted_field_count,
            "contains_plaintext_credentials": result.contains_plaintext_credentials,
            "pruned": list(result.pruned),
        }
    )
    return 0


def _verify(name: str) -> int:
    settings = get_settings()
    result = backup_service.verify_backup(settings, name)
    _print_json(
        {
            "name": result.name,
            "valid": result.valid,
            "file_count": result.file_count,
            "total_bytes": result.total_bytes,
            "database_revision": result.database_revision,
            "encrypted_field_count": result.encrypted_field_count,
            "encryption_verified": result.encryption_verified,
            "contains_plaintext_credentials": result.contains_plaintext_credentials,
            "warnings": list(result.warnings),
        }
    )
    return 0


def _restore(name: str, *, confirmed: bool, pre_restore: bool, reason: str) -> int:
    settings = get_settings()
    if not confirmed:
        # 未确认时只做只读校验，让运维先看到结论
        print(f"未提供 --yes，仅执行校验：{name}", file=sys.stderr)
        return _verify(name)

    print(
        "注意：如果后端进程仍在运行，请先停止它（docker compose stop backend），"
        "否则可能存在并发写入；命令本身也会在替换失败时回滚。",
        file=sys.stderr,
    )
    result = backup_service.restore_backup(
        settings,
        name,
        trigger="cli",
        reason=reason,
        pre_restore=pre_restore,
    )
    _print_json(
        {
            "name": result.name,
            "status": result.status,
            "database_revision": result.database_revision,
            "schema_upgraded": result.schema_upgraded,
            "node_count": result.node_count,
            "subscription_count": result.subscription_count,
            "encrypted_field_count": result.encrypted_field_count,
            "pre_restore_backup": result.pre_restore_backup,
            "duration_ms": result.duration_ms,
            "message": result.message,
            "warnings": list(result.warnings),
        }
    )
    return 0


def _prune() -> int:
    settings = get_settings()
    result = backup_service.prune_backups(settings)
    _print_json(
        {
            "removed": list(result.removed),
            "kept": list(result.kept),
            "retention_count": result.retention_count,
        }
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    settings = get_settings()
    configure_logging(settings)

    try:
        if args.command == "list":
            return _list_backups()
        if args.command == "operations":
            return _operations()
        if args.command == "backup":
            return _create_backup(args.reason)
        if args.command == "verify":
            return _verify(args.name)
        if args.command == "prune":
            return _prune()
        if args.command == "restore":
            return _restore(
                args.name,
                confirmed=bool(args.yes),
                pre_restore=not args.skip_pre_restore_backup,
                reason=args.reason,
            )
    except ServiceError as exc:
        print(f"操作失败：{exc.message}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - 命令入口需要把任意失败转成非零退出码
        print(f"操作失败（{type(exc).__name__}）：{exc}", file=sys.stderr)
        return 1

    parser.error("未知的维护命令")
    return 2


if __name__ == "__main__":  # pragma: no cover - 命令入口
    raise SystemExit(main())
