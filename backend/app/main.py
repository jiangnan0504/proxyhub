"""ProxyHub 后端入口。

已实现：健康检查、管理员认证、节点管理、机场订阅、Mihomo 配置生成、DDNS、
Cloudflare DNS、任务日志、备份恢复、系统设置与 VPS / 3x-ui 管理。
尚未实现：多用户与角色权限。
"""

from __future__ import annotations

import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import StatementError

from app import __version__
from app.api.router import api_router
from app.core.config import get_settings
from app.core.crypto import (
    CredentialCipherError,
    current_key_fingerprint,
    encryption_configured,
)
from app.core.logging import configure_logging
from app.core.security import password_is_weak
from app.db.session import get_session_factory
from app.scheduler import start_scheduler, stop_scheduler
from app.services.errors import ServiceError
from app.services import runtime_settings

logger = logging.getLogger(__name__)

settings = get_settings()
configure_logging(settings)


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    application.state.started_at = time.monotonic()
    settings.ensure_directories()

    # 运行期设置（当前为 DoH）优先于环境变量；读取失败不影响进程启动。
    try:
        session = get_session_factory()()
        try:
            runtime_settings.load_into_settings(session, settings)
        finally:
            session.close()
    except Exception:  # noqa: BLE001 - 设置读取失败不应阻止健康检查
        logger.warning("读取运行期系统设置失败，将继续使用环境变量默认值", exc_info=True)
    # VPS 长任务：进程重启后把遗留的 running 记录标记为失败，避免界面一直转圈。
    try:
        session = get_session_factory()()
        try:
            from app.services.vps.jobs import mark_interrupted

            interrupted = mark_interrupted(session)
            if interrupted:
                logger.warning("发现 %s 个未完成的 VPS 任务，已标记为失败", interrupted)
        finally:
            session.close()
    except Exception:  # noqa: BLE001 - 迁移尚未执行时不应阻塞启动
        logger.warning("恢复 VPS 任务状态失败（可能是数据库尚未迁移）", exc_info=True)
    logger.info(
        "%s v%s 启动（environment=%s，database=%s，data_dir=%s）",
        settings.app_name,
        __version__,
        settings.environment,
        settings.database_url_display,
        settings.data_dir,
    )
    if not settings.auth_enabled:
        logger.warning(
            "未配置 PROXYHUB_ADMIN_PASSWORD：如尚未完成管理员首次注册，管理接口将返回 503"
        )
    elif password_is_weak(settings):
        logger.warning("管理员口令长度不足 %s 位，建议更换为更长的随机口令", 8)

    if not encryption_configured(settings):
        # 敏感数据加密同样 fail closed：没有密钥就不读写订阅地址与节点凭据
        logger.warning(
            "未配置可用的数据加密密钥（PROXYHUB_ENCRYPTION_KEY / "
            "PROXYHUB_ENCRYPTION_KEY_FILE）：订阅与节点敏感字段的读写将返回 503"
        )
    else:
        # 只记录密钥摘要，绝不记录密钥本身
        logger.info("数据加密密钥已加载（fingerprint=%s）", current_key_fingerprint(settings))
    # 订阅自动刷新调度器：只在当前进程内运行（单进程），
    # 计划与执行记录都落在数据库中，因此重启后可以恢复。
    scheduler = start_scheduler(settings)
    if scheduler is None:
        logger.warning(
            "订阅自动刷新调度器未启动（PROXYHUB_SCHEDULER_ENABLED=false）："
            "自动刷新不会执行，手动刷新仍可用"
        )

    try:
        yield
    finally:
        stop_scheduler()
        logger.info("%s 已停止", settings.app_name)


app = FastAPI(
    title=f"{settings.app_name} API",
    description="代理节点、机场订阅、Mihomo 配置生成与 DDNS 管理服务（管理接口需登录）",
    version=__version__,
    docs_url="/docs",
    redoc_url=None,
    openapi_url=f"{settings.api_prefix}/openapi.json",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router, prefix=settings.api_prefix)

@app.exception_handler(ServiceError)
async def handle_service_error(_request: Request, exc: ServiceError) -> JSONResponse:
    """业务异常 → 结构化中文错误响应（不包含订阅地址、令牌或认证信息）。"""
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.message, "code": exc.code},
        headers=exc.headers,
    )


@app.exception_handler(CredentialCipherError)
async def handle_credential_cipher_error(_request: Request, exc: CredentialCipherError) -> JSONResponse:
    """加密相关错误 → 503。

    缺少密钥、密钥不匹配或密文损坏时都必须 fail closed：既不返回数据，
    也不把密文或密钥细节写进响应。消息本身是固定文案，不含任何凭据。
    """
    logger.error("敏感数据加解密不可用：%s", type(exc).__name__)
    return JSONResponse(
        status_code=503,
        content={"detail": str(exc), "code": "credential_cipher_unavailable"},
    )


@app.exception_handler(StatementError)
async def handle_statement_error(_request: Request, exc: StatementError) -> JSONResponse:
    """绑定参数处理阶段的异常 → 503 / 500。

    SQLAlchemy 会把 ``process_bind_param`` 里抛出的异常包装成 ``StatementError``，
    因此加密密钥缺失不会以 :class:`CredentialCipherError` 的形式直接冒泡。
    这里把原始异常取出来区分对待，并且**不**回显语句与参数
    （连接层已开启 ``hide_parameters``，这里是第二道防线）。
    """
    original = getattr(exc, "orig", None)
    if isinstance(original, CredentialCipherError):
        logger.error("敏感数据加解密不可用：%s", type(original).__name__)
        return JSONResponse(
            status_code=503,
            content={"detail": str(original), "code": "credential_cipher_unavailable"},
        )
    logger.error("数据库语句执行失败：%s", type(exc).__name__)
    return JSONResponse(
        status_code=500,
        content={"detail": "数据库操作失败", "code": "database_error"},
    )


@app.get("/", include_in_schema=False)
def read_root() -> dict[str, str]:
    """根路径：返回最基本的服务信息，便于手工确认服务已启动。"""
    return {
        "app": settings.app_name,
        "version": __version__,
        "environment": settings.environment,
        "health": f"{settings.api_prefix}/health",
        "docs": "/docs",
    }
