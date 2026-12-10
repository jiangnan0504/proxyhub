"""Pydantic 数据模型（API 契约）。"""

from app.schemas.auth import LoginRequest, LoginResponse, SessionResponse
from app.schemas.common import Page, PageMeta
from app.schemas.config import (
    ConfigBuildRequest,
    ConfigCurrent,
    ConfigGenerated,
    ConfigOutputToken,
    ConfigPreview,
    ConfigProfile,
    ConfigProfileOptions,
    ConfigProfilePreset,
    ConfigReviewCheck,
    ConfigReviewCompatibility,
    ConfigReviewResult,
    ConfigValidation,
)
from app.schemas.health import DatabaseHealth, HealthResponse
from app.schemas.node import (
    NodeCreate,
    NodeEnabledUpdate,
    NodeImportRequest,
    NodeImportResult,
    NodeRead,
    NodeUpdate,
)
from app.schemas.subscription import (
    SubscriptionCreate,
    SubscriptionDeleteResult,
    SubscriptionRead,
    SubscriptionRefreshResult,
    SubscriptionUpdate,
    SubscriptionUrlRead,
)

__all__ = [
    "ConfigBuildRequest",
    "ConfigCurrent",
    "ConfigGenerated",
    "ConfigOutputToken",
    "ConfigPreview",
    "ConfigProfile",
    "ConfigProfileOptions",
    "ConfigProfilePreset",
    "ConfigReviewCheck",
    "ConfigReviewCompatibility",
    "ConfigReviewResult",
    "ConfigValidation",
    "DatabaseHealth",
    "HealthResponse",
    "LoginRequest",
    "LoginResponse",
    "SessionResponse",
    "NodeCreate",
    "NodeEnabledUpdate",
    "NodeImportRequest",
    "NodeImportResult",
    "NodeRead",
    "NodeUpdate",
    "Page",
    "PageMeta",
    "SubscriptionCreate",
    "SubscriptionDeleteResult",
    "SubscriptionRead",
    "SubscriptionRefreshResult",
    "SubscriptionUpdate",
    "SubscriptionUrlRead",
]
