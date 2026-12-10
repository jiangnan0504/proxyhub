"""运行期系统设置的读取与持久化。

当前只覆盖 DoH。数据库无记录时沿用环境变量；保存后数据库值优先，
并立即修改进程内共享的 ``Settings`` 对象，无需重启后端。
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.system_settings import SystemSettings
from app.services.doh_resolver import parse_doh_url
from app.services.errors import ValidationError

SETTINGS_ID = 1


def get_row(db: Session) -> SystemSettings | None:
    return db.get(SystemSettings, SETTINGS_ID)


def load_into_settings(db: Session, settings: Settings) -> None:
    row = get_row(db)
    if row is None:
        return
    settings.doh_enabled = bool(row.doh_enabled)
    settings.doh_url = row.doh_url
    settings.doh_fallback_system_dns = bool(row.doh_fallback_system_dns)


def save_doh_settings(
    db: Session,
    settings: Settings,
    *,
    enabled: bool,
    url: str,
    fallback_system_dns: bool,
) -> SystemSettings:
    normalized = (url or "").strip()
    try:
        parse_doh_url(normalized)
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc

    row = get_row(db)
    if row is None:
        row = SystemSettings(id=SETTINGS_ID)
        db.add(row)
    row.doh_enabled = bool(enabled)
    row.doh_url = normalized
    row.doh_fallback_system_dns = bool(fallback_system_dns)
    db.commit()
    db.refresh(row)

    settings.doh_enabled = bool(enabled)
    settings.doh_url = normalized
    settings.doh_fallback_system_dns = bool(fallback_system_dns)
    return row
