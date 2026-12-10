"""聚合所有 API 路由。

分成两个分组，避免逐个接口重复声明依赖：
* 公开分组：健康检查、登录。
* 管理分组：节点、订阅、配置生成等，统一要求管理员认证。
  配置生成中的订阅输出接口使用独立令牌，单独注册在公开分组。
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.api.deps import require_admin
from app.api.routes import (
    auth,
    backups,
    camouflage,
    certificates,
    cloudflare,
    config,
    ddns,
    health,
    nodes,
    onboarding,
    probe_reports,
    subscriptions,
    system,
    tasks,
    vps,
    vps_terminal,
)
from app.services.backup_service import require_not_maintenance

public_router = APIRouter()
public_router.include_router(health.router)
public_router.include_router(auth.router)
public_router.include_router(config.public_router)
public_router.include_router(probe_reports.router)
public_router.include_router(onboarding.public_router)

admin_router = APIRouter(
    dependencies=[Depends(require_admin), Depends(require_not_maintenance)]
)
admin_router.include_router(nodes.router)
admin_router.include_router(subscriptions.router)
admin_router.include_router(config.router)
admin_router.include_router(tasks.router)
admin_router.include_router(backups.router)
admin_router.include_router(ddns.router)
admin_router.include_router(cloudflare.router)
admin_router.include_router(system.router)
admin_router.include_router(vps.router)
admin_router.include_router(certificates.router)
admin_router.include_router(camouflage.router)
admin_router.include_router(onboarding.protected_router)

api_router = APIRouter()
api_router.include_router(public_router)
api_router.include_router(admin_router)
# WebSocket 终端自行校验令牌（浏览器无法为 WebSocket 设置 Authorization 头），
# 因此不挂在带 require_admin 依赖的 admin_router 下。
api_router.include_router(vps_terminal.ws_router)
