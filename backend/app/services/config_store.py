"""生成配置的持久化，以及"订阅输出"用的独立令牌。

两点要求驱动了这个模块：

1. **不覆盖上一份可用配置**：只有在生成并通过校验后才会写盘，
   且写入采用"先写临时文件再原子替换"，中途失败不会留下半截 YAML。
2. **订阅输出使用不可猜测的独立令牌**：令牌与管理员口令无关，
   单独存放在 ``app_meta`` 表中，可随时重置；重置后旧链接立即失效。
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import yaml
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.app_meta import AppMeta

CURRENT_FILE_NAME = "mihomo.yaml"
OUTPUT_TOKEN_KEY = "mihomo_output_token"
OUTPUT_TOKEN_BYTES = 32


@dataclass
class StoredConfig:
    """当前已保存配置的元信息。"""

    exists: bool
    text: str | None = None
    generated_at: datetime | None = None
    node_count: int = 0
    size_bytes: int = 0
    checksum: str | None = None


def current_path(settings: Settings) -> Path:
    return settings.resolved_config_dir / CURRENT_FILE_NAME


def save_config(settings: Settings, text: str) -> Path:
    """原子写入当前配置，返回文件路径。"""
    settings.ensure_directories()
    target = current_path(settings)
    temporary = target.with_name(f"{target.name}.tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, target)
    return target


def _count_proxies(text: str) -> int:
    try:
        payload = yaml.safe_load(text)
    except yaml.YAMLError:
        return 0
    if not isinstance(payload, dict):
        return 0
    proxies = payload.get("proxies")
    return len(proxies) if isinstance(proxies, list) else 0


def read_current(settings: Settings) -> StoredConfig:
    """读取当前配置；不存在时返回 ``exists=False``，不抛异常。"""
    target = current_path(settings)
    if not target.is_file():
        return StoredConfig(exists=False)

    text = target.read_text(encoding="utf-8")
    stat = target.stat()
    return StoredConfig(
        exists=True,
        text=text,
        generated_at=datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc),
        node_count=_count_proxies(text),
        size_bytes=stat.st_size,
        checksum=hashlib.sha256(text.encode("utf-8")).hexdigest(),
    )


# --------------------------------------------------------------------------- #
# 订阅输出令牌
# --------------------------------------------------------------------------- #

def _read_token(db: Session) -> str | None:
    row = db.get(AppMeta, OUTPUT_TOKEN_KEY)
    value = (row.value or "").strip() if row is not None else ""
    return value or None


def _write_token(db: Session, token: str) -> str:
    row = db.get(AppMeta, OUTPUT_TOKEN_KEY)
    if row is None:
        db.add(AppMeta(key=OUTPUT_TOKEN_KEY, value=token))
    else:
        row.value = token
    db.commit()
    return token


def get_output_token(db: Session, settings: Settings) -> str:
    """返回订阅输出令牌；首次访问时生成并持久化。"""
    token = _read_token(db)
    if token is not None:
        return token
    return _write_token(db, secrets.token_urlsafe(OUTPUT_TOKEN_BYTES))


def rotate_output_token(db: Session) -> str:
    """重置令牌；旧链接立即失效。"""
    return _write_token(db, secrets.token_urlsafe(OUTPUT_TOKEN_BYTES))


def token_matches(db: Session, candidate: str | None) -> bool:
    """常量时间比较令牌，避免通过响应时间推断内容。"""
    expected = _read_token(db)
    if not expected or not candidate:
        return False
    return hmac.compare_digest(expected, candidate)


def subscription_path(token: str) -> str:
    """对外暴露的订阅路径（不含主机名，避免写死部署地址）。"""
    return f"/api/config/sub/{token}"