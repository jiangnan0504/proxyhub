"""ORM 模型集合。

迁移脚本通过导入本模块来获取全部表定义。
"""

from app.db.base import Base
from app.models.admin_user import AdminUser
from app.models.app_meta import AppMeta
from app.models.cloudflare_connection import CloudflareConnection, CloudflareOperation
from app.models.ddns_record import DdnsIpSource, DdnsRecord, DdnsSyncStatus
from app.models.deepseek_settings import DeepSeekSettings
from app.models.node import Node, NodeOrigin, ProxyProtocol
from app.models.node_subscription import NodeSubscription
from app.models.subscription import RefreshStatus, Subscription
from app.models.system_settings import SystemSettings
from app.models.task_run import (
    FINISHED_TASK_STATUSES,
    TaskRun,
    TaskRunStatus,
    TaskTrigger,
    TaskType,
)
from app.models.vps import (
    PANEL_KIND_XUI,
    VpsAuthMethod,
    VpsCamouflageSite,
    VpsCamouflageSiteStatus,
    VpsCertificate,
    VpsCertificateStatus,
    VpsOperation,
    VpsOperationStatus,
    VpsPanel,
    VpsPanelStatus,
    VpsServer,
    VpsServerStatus,
)

__all__ = [
    "Base",
    "AdminUser",
    "AppMeta",
    "CloudflareConnection",
    "CloudflareOperation",
    "DdnsIpSource",
    "DdnsRecord",
    "DdnsSyncStatus",
    "DeepSeekSettings",
    "FINISHED_TASK_STATUSES",
    "Node",
    "NodeOrigin",
    "NodeSubscription",
    "ProxyProtocol",
    "RefreshStatus",
    "Subscription",
    "SystemSettings",
    "TaskRun",
    "TaskRunStatus",
    "TaskTrigger",
    "TaskType",
    "PANEL_KIND_XUI",
    "VpsAuthMethod",
    "VpsCamouflageSite",
    "VpsCamouflageSiteStatus",
    "VpsCertificate",
    "VpsCertificateStatus",
    "VpsOperation",
    "VpsOperationStatus",
    "VpsPanel",
    "VpsPanelStatus",
    "VpsServer",
    "VpsServerStatus",
]
