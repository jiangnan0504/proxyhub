"""健康检查的响应模型。"""

from __future__ import annotations

from pydantic import BaseModel, Field

from app.schemas.task import SchedulerStatusRead


class DatabaseHealth(BaseModel):
    """数据库连通性信息。"""

    status: str = Field(description="ok 表示连接正常，error 表示连接失败")
    driver: str = Field(description="数据库方言，例如 sqlite")
    url: str = Field(description="脱敏后的数据库地址")
    revision: str | None = Field(default=None, description="当前数据库的 Alembic 版本")
    detail: str | None = Field(default=None, description="异常信息（仅失败时返回）")


class EncryptionHealth(BaseModel):
    """敏感数据静态加密的可用性。

    只报告"是否可用"，不返回密钥、密钥摘要或任何密文：
    ``/api/health`` 是公开接口，不能成为离线爆破弱密钥的辅助信息。
    """

    configured: bool = Field(description="是否已配置可用的数据加密密钥")
    detail: str | None = Field(default=None, description="不可用时的原因说明（不含密钥内容）")


class HealthResponse(BaseModel):
    """GET /api/health 的响应体。"""

    status: str = Field(description="ok 表示全部依赖正常，degraded 表示存在异常")
    app: str
    version: str
    environment: str
    uptime_seconds: float
    database: DatabaseHealth
    encryption: EncryptionHealth
    scheduler: SchedulerStatusRead = Field(
        description="订阅自动刷新调度器状态；mode 固定为 single-process（本阶段只支持单进程运行）"
    )