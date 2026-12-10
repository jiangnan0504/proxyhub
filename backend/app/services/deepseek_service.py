"""DeepSeek 配置、连接测试与 API 调用。

所有 DeepSeek 网络请求都从这里发出，节点生成器只消费结构化规划结果。
数据库配置优先于环境变量；API Key 只写入加密列，任何读取接口都不回显明文。
"""

from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.redaction import redact_text
from app.models.deepseek_settings import DeepSeekSettings
from app.models.mixins import utcnow
from app.services.errors import ServiceError, ValidationError

logger = logging.getLogger(__name__)

SETTINGS_ID = 1
_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")


class DeepSeekUnavailableError(ServiceError):
    status_code = 503
    code = "deepseek_not_configured"


class DeepSeekProviderError(ServiceError):
    status_code = 502
    code = "deepseek_provider_failed"


@dataclass(frozen=True)
class DeepSeekConfig:
    api_key: str | None
    base_url: str
    model: str
    timeout: float
    source: Literal["runtime", "environment"]
    api_key_source: Literal["runtime", "environment", "none"]
    verified_at: datetime | None = None
    last_error: str | None = None
    updated_at: datetime | None = None

    @property
    def configured(self) -> bool:
        return bool((self.api_key or "").strip())


def get_row(db: Session) -> DeepSeekSettings | None:
    return db.get(DeepSeekSettings, SETTINGS_ID)


def _normalize_base_url(value: str) -> str:
    text = (value or "").strip().rstrip("/")
    if not text:
        raise ValidationError("请填写 DeepSeek Base URL")
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError as exc:
        raise ValidationError("DeepSeek Base URL 格式不正确") from exc
    if parts.scheme != "https" or not parts.hostname:
        raise ValidationError("DeepSeek Base URL 必须使用 https://，例如 https://api.deepseek.com")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValidationError("DeepSeek Base URL 不能包含账号、查询参数或片段")
    if len(text) > 512:
        raise ValidationError("DeepSeek Base URL 过长")
    return text


def _normalize_model(value: str) -> str:
    text = (value or "").strip()
    if not text or not _MODEL_RE.match(text):
        raise ValidationError("DeepSeek 模型名称格式不正确")
    return text


def _normalize_timeout(value: float) -> float:
    timeout = float(value)
    if not 1.0 <= timeout <= 120.0:
        raise ValidationError("DeepSeek 超时必须在 1-120 秒之间")
    return timeout


def _effective_text(runtime_value: str | None, environment_value: str | None) -> str | None:
    if runtime_value is not None and str(runtime_value).strip():
        return str(runtime_value).strip()
    if environment_value is not None and str(environment_value).strip():
        return str(environment_value).strip()
    return None


def get_config(db: Session, settings: Settings) -> DeepSeekConfig:
    row = get_row(db)
    runtime_key = (row.api_key or "").strip() if row is not None else ""
    environment_key = (settings.deepseek_api_key or "").strip()
    api_key = runtime_key or environment_key or None
    base_url = _effective_text(
        row.base_url if row is not None else None,
        settings.deepseek_base_url,
    ) or "https://api.deepseek.com"
    model = _effective_text(
        row.model if row is not None else None,
        settings.deepseek_model,
    ) or "deepseek-chat"
    runtime_timeout = row.timeout if row is not None else None
    timeout = float(runtime_timeout if runtime_timeout is not None else settings.deepseek_timeout)
    has_runtime_config = bool(
        row is not None
        and (
            runtime_key
            or row.base_url
            or row.model
            or row.timeout is not None
        )
    )
    api_key_source: Literal["runtime", "environment", "none"]
    if runtime_key:
        api_key_source = "runtime"
    elif environment_key:
        api_key_source = "environment"
    else:
        api_key_source = "none"
    return DeepSeekConfig(
        api_key=api_key,
        base_url=base_url.rstrip("/"),
        model=model,
        timeout=timeout,
        source="runtime" if has_runtime_config else "environment",
        api_key_source=api_key_source,
        verified_at=row.verified_at if row is not None else None,
        last_error=row.last_error if row is not None else None,
        updated_at=row.updated_at if row is not None else None,
    )


def save_config(
    db: Session,
    settings: Settings,
    *,
    api_key: str | None,
    clear_api_key: bool,
    base_url: str,
    model: str,
    timeout: float,
) -> DeepSeekConfig:
    if api_key and clear_api_key:
        raise ValidationError("不能同时填写新 API Key 和清除现有 Key")
    normalized_key = (api_key or "").strip()
    if normalized_key and len(normalized_key) < 8:
        raise ValidationError("DeepSeek API Key 长度不足")
    normalized_base = _normalize_base_url(base_url)
    normalized_model = _normalize_model(model)
    normalized_timeout = _normalize_timeout(timeout)

    row = get_row(db)
    if row is None:
        row = DeepSeekSettings(id=SETTINGS_ID)
        db.add(row)
    if clear_api_key:
        row.api_key = None
    elif normalized_key:
        row.api_key = normalized_key
    row.base_url = normalized_base
    row.model = normalized_model
    row.timeout = normalized_timeout
    row.verified_at = None
    row.last_error = None
    db.commit()
    db.refresh(row)
    logger.info("DeepSeek 配置已保存：model=%s timeout=%.1fs", row.model, row.timeout)
    return get_config(db, settings)


def delete_config(db: Session) -> bool:
    row = get_row(db)
    if row is None:
        return False
    db.delete(row)
    db.commit()
    logger.info("DeepSeek 数据库配置已删除，回退到环境变量")
    return True


def _parse_error_detail(raw: bytes) -> str:
    if not raw:
        return "未知错误"
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return redact_text(raw[:300].decode("utf-8", "replace")) or "未知错误"
    if isinstance(payload, dict):
        error = payload.get("error")
        if isinstance(error, dict):
            message = error.get("message") or error.get("detail")
            if message:
                return redact_text(str(message))[:300]
        message = payload.get("message")
        if message:
            return redact_text(str(message))[:300]
    return redact_text(str(payload))[:300] or "未知错误"


def _request_json(
    config: DeepSeekConfig,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    api_key = (config.api_key or "").strip()
    if not api_key:
        raise DeepSeekUnavailableError("请先在系统设置中配置 DeepSeek API Key")
    base_url = _normalize_base_url(config.base_url)
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Accept": "application/json",
        "User-Agent": "proxyhub-deepseek/1.0",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        f"{base_url}{path}",
        data=data,
        method=method,
        headers=headers,
    )
    try:
        with urllib.request.urlopen(request, timeout=config.timeout) as response:
            raw = response.read(2 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        detail = _parse_error_detail(exc.read(64 * 1024))
        logger.warning("DeepSeek HTTP 错误：%s", exc.code)
        raise DeepSeekProviderError(
            f"DeepSeek 调用失败（HTTP {exc.code}）：{detail}"
        ) from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        logger.warning("DeepSeek 网络错误：%s", type(exc).__name__)
        raise DeepSeekProviderError("DeepSeek 网络请求失败，请检查后端外网连接") from exc
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DeepSeekProviderError("DeepSeek 返回格式不合法，未执行任何变更") from exc
    if not isinstance(payload, dict):
        raise DeepSeekProviderError("DeepSeek 返回格式不合法，未执行任何变更")
    return payload


def _record_verification(db: Session, *, error: str | None) -> None:
    row = get_row(db)
    if row is None:
        row = DeepSeekSettings(id=SETTINGS_ID)
        db.add(row)
    row.verified_at = utcnow() if error is None else None
    row.last_error = error
    db.commit()


def verify_config(db: Session, config: DeepSeekConfig) -> str:
    if not config.configured:
        raise DeepSeekUnavailableError("请先在系统设置中配置 DeepSeek API Key")
    try:
        payload = _request_json(config, "GET", "/models")
    except DeepSeekProviderError as exc:
        _record_verification(db, error=exc.message[:500])
        raise
    models = payload.get("data")
    count = len(models) if isinstance(models, list) else 0
    _record_verification(db, error=None)
    return f"DeepSeek 连接成功，模型列表读取正常（{count} 个模型）"


def chat_completion_json(
    config: DeepSeekConfig,
    *,
    system_prompt: str,
    user_prompt: str,
) -> dict[str, Any]:
    body = {
        "model": config.model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt[:1200]},
        ],
        "temperature": 0,
        "response_format": {"type": "json_object"},
    }
    payload = _request_json(config, "POST", "/chat/completions", body=body)
    try:
        content = payload["choices"][0]["message"]["content"]
        plan_payload = json.loads(content)
    except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
        raise DeepSeekProviderError("DeepSeek 返回格式不合法，未执行任何变更") from exc
    if not isinstance(plan_payload, dict):
        raise DeepSeekProviderError("DeepSeek 返回格式不合法，未执行任何变更")
    return plan_payload
