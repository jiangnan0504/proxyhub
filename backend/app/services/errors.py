"""服务层异常，统一由 API 层转换为可读的错误响应。"""

from __future__ import annotations


class ServiceError(Exception):
    """业务异常基类。

    ``headers`` 允许个别异常（例如 401）附带响应头，例如 ``WWW-Authenticate``。
    """

    status_code = 400
    code = "service_error"
    headers: dict[str, str] | None = None

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class NotFoundError(ServiceError):
    status_code = 404
    code = "not_found"


class ConflictError(ServiceError):
    status_code = 409
    code = "conflict"


class ValidationError(ServiceError):
    status_code = 422
    code = "validation_error"


class UnauthorizedError(ServiceError):
    """未认证或登录已过期。消息固定，不回显任何输入内容。"""

    status_code = 401
    code = "unauthorized"
    headers = {"WWW-Authenticate": "Bearer"}


class AuthUnavailableError(ServiceError):
    """未配置管理员口令：拒绝所有管理请求，而不是放行。"""

    status_code = 503
    code = "auth_not_configured"


class ConfigurationError(ServiceError):
    """配置生成/校验失败。"""

    status_code = 422
    code = "config_invalid"


class MaintenanceError(ServiceError):
    """维护模式进行中：为避免与恢复过程争抢数据库文件，暂时拒绝写操作。"""

    status_code = 503
    code = "maintenance_in_progress"
    headers = {"Retry-After": "30"}


class ReportUnavailableError(ServiceError):
    """未配置实测上报令牌：拒绝匿名写入，而不是放行。"""

    status_code = 503
    code = "report_not_configured"
