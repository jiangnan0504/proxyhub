"""VPS 服务层异常。

全部继承 :class:`~app.services.errors.ServiceError`，由 API 层统一转换；
消息里不包含密码、私钥或 Token。
"""

from __future__ import annotations

from app.services.errors import ServiceError


class SshConnectionError(ServiceError):
    """SSH 无法建立连接或认证失败。"""

    status_code = 502
    code = "vps_ssh_failed"


class SshHostKeyMismatchError(ServiceError):
    """主机指纹与首次记录不一致，必须人工确认后才允许继续。"""

    status_code = 409
    code = "vps_host_key_changed"


class RemoteCommandError(ServiceError):
    """远端脚本执行失败。"""

    status_code = 502
    code = "vps_remote_command_failed"


class RemoteUploadError(ServiceError):
    """SFTP 上传失败或服务器未启用 SFTP。"""

    status_code = 502
    code = "vps_upload_failed"


class RemoteUploadConflict(ServiceError):
    """目标文件已存在且未允许覆盖。"""

    status_code = 409
    code = "vps_upload_conflict"


class RemoteFileListError(ServiceError):
    """SFTP 目录读取失败。"""

    status_code = 502
    code = "vps_file_list_failed"


class PanelApiError(ServiceError):
    """3x-ui 面板接口调用失败。"""

    status_code = 502
    code = "vps_panel_api_failed"


class PanelUnavailableError(ServiceError):
    """面板未安装或未配置。"""

    status_code = 409
    code = "vps_panel_unavailable"
