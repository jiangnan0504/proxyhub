#!/usr/bin/env python3
"""Drop container privileges to PUID/PGID after preparing writable data directories.

The container starts as root so it can repair ownership of bind-mounted data,
logs and backups. It then executes the requested command as an unprivileged
user. This keeps the application compatible with NAS UID mappings without
depending on gosu, su-exec or an extra init process.
"""

from __future__ import annotations

import grp
import os
import pwd
import subprocess
import sys
from pathlib import Path

DEFAULT_UID = 1001
DEFAULT_GID = 1001
DIRECTORY_ENV_VARS = (
    ("PROXYHUB_DATA_DIR", "/app/data"),
    ("PROXYHUB_LOG_DIR", "/app/logs"),
    ("PROXYHUB_BACKUP_DIR", "/app/backups"),
)


def _read_id(name: str, default: int) -> int:
    raw = os.environ.get(name, str(default)).strip()
    try:
        value = int(raw)
    except ValueError as exc:
        raise SystemExit(f"[entrypoint] {name} 必须是整数，当前值：{raw!r}") from exc
    if value < 0:
        raise SystemExit(f"[entrypoint] {name} 不能为负数，当前值：{value}")
    return value


def _ensure_group(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        subprocess.run(
            ["groupadd", "--gid", str(gid), "proxyhub"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        return grp.getgrgid(gid).gr_name


def _ensure_user(uid: int, gid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        subprocess.run(
            [
                "useradd",
                "--uid",
                str(uid),
                "--gid",
                str(gid),
                "--no-create-home",
                "--home-dir",
                "/tmp",
                "--shell",
                "/usr/sbin/nologin",
                "proxyhub",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        return pwd.getpwuid(uid).pw_name


def _chown_tree(path: Path, uid: int, gid: int) -> bool:
    """Best-effort recursive chown; unsupported network mounts are tolerated."""
    complete = True
    for root, directories, files in os.walk(path, followlinks=False):
        for item in (Path(root), *(Path(root) / name for name in directories + files)):
            try:
                os.chown(item, uid, gid, follow_symlinks=False)
            except OSError as exc:
                complete = False
                print(
                    f"[entrypoint] 无法修改 {item} 的属主（{exc}）；"
                    "若后续写入失败，请为容器用户授予该目录写权限",
                    file=sys.stderr,
                )
    return complete


def _directory_paths() -> list[Path]:
    directories: list[Path] = []
    for env_name, default in DIRECTORY_ENV_VARS:
        directories.append(Path(os.environ.get(env_name, default)).expanduser())
    config_dir = (os.environ.get("PROXYHUB_CONFIG_DIR") or "").strip()
    if config_dir:
        directories.append(Path(config_dir).expanduser())
    bootstrap_ssh_dir = (os.environ.get("PROXYHUB_BOOTSTRAP_SSH_DIR") or "").strip()
    if bootstrap_ssh_dir:
        directories.append(Path(bootstrap_ssh_dir).expanduser())
    gateway_state_dir = (os.environ.get("PROXYHUB_GATEWAY_STATE_DIR") or "").strip()
    if gateway_state_dir:
        directories.append(Path(gateway_state_dir).expanduser())
    return list(dict.fromkeys(directories))


def _prepare_directories(uid: int, gid: int) -> list[Path]:
    directories = _directory_paths()
    for path in directories:
        path.mkdir(parents=True, exist_ok=True)
    for path in directories:
        _chown_tree(path, uid, gid)
    return directories


def _assert_writable(paths: list[Path]) -> None:
    for path in paths:
        probe = path / ".proxyhub-write-test"
        try:
            probe.write_text("ok", encoding="ascii")
            probe.unlink()
        except OSError as exc:
            raise SystemExit(
                f"[entrypoint] 目录不可写：{path}（{exc}）。"
                "请检查 PUID/PGID、宿主机目录权限，或避免把 SQLite 数据目录放在只读网络共享上。"
            ) from exc


def main(argv: list[str]) -> int:
    if not argv:
        raise SystemExit("[entrypoint] 缺少要执行的命令")

    uid = _read_id("PUID", DEFAULT_UID)
    gid = _read_id("PGID", DEFAULT_GID)
    current_uid = os.geteuid()

    if current_uid == 0:
        directories = _prepare_directories(uid, gid)
        if uid != 0:
            group_name = _ensure_group(gid)
            user_name = _ensure_user(uid, gid)
            os.setgroups([gid])
            os.setgid(gid)
            os.setuid(uid)
            os.environ.update(
                HOME="/tmp",
                USER=user_name,
                LOGNAME=user_name,
                PUID=str(uid),
                PGID=str(gid),
            )
            print(
                f"[entrypoint] 已切换到 {user_name}:{group_name} ({uid}:{gid})",
                flush=True,
            )
        else:
            print("[entrypoint] PUID/PGID 为 0，继续以 root 运行", flush=True)
    else:
        directories = _directory_paths()
        print(
            f"[entrypoint] 容器已由非 root 用户启动（UID={current_uid}），跳过降权",
            flush=True,
        )

    _assert_writable(directories)
    os.execvp(argv[0], argv)
    return 0


if __name__ == "__main__":
    arguments = sys.argv[1:]
    if arguments[:1] == ["--"]:
        arguments = arguments[1:]
    raise SystemExit(main(arguments))
