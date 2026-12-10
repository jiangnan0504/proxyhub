"""备份与恢复的请求、响应模型。

所有响应都只包含元信息（名称、大小、校验值、迁移版本、计数与脱敏摘要），
**不包含**订阅地址、节点 UUID、密码、加密密钥或归档内文件内容。

敏感数据提示：备份归档可能包含明文节点凭据（生成的 mihomo.yaml），
因此下载与恢复接口都要求管理员认证，并在响应里显式标记敏感性。
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class BackupInfoRead(BaseModel):
    """备份目录中的一份备份。"""

    name: str = Field(description="备份文件名（同时是下载与恢复时使用的标识）")
    size_bytes: int = Field(description="归档文件大小")
    created_at: datetime
    manifest_present: bool = Field(description="是否存在同名清单文件")
    file_count: int = Field(description="归档内文件数量")
    total_bytes: int = Field(description="归档内文件解压后总大小")
    database_revision: str | None = Field(description="备份时的数据库迁移版本")
    has_config: bool = Field(description="是否包含生成的配置目录")
    contains_plaintext_credentials: bool = Field(
        description="归档内是否可能含明文节点凭据（生成的 mihomo.yaml）"
    )
    format_version: int = Field(description="备份格式版本")
    key_fingerprint: str | None = Field(description="备份时的加密密钥指纹（不可逆摘要）")
    sensitivity: str = Field(description="敏感性说明")


class BackupListRead(BaseModel):
    """备份列表与相关策略。"""

    items: list[BackupInfoRead]
    backup_dir: str = Field(description="备份目录（容器内绝对路径）")
    retention_count: int = Field(description="保留份数")
    include_config: bool = Field(description="备份是否包含生成配置目录")
    pre_restore_backup: bool = Field(description="恢复前是否自动创建还原前备份")
    sensitivity_note: str


class BackupCreateResult(BaseModel):
    """一次备份创建的结果。"""

    name: str
    format_version: int
    created_at: datetime
    size_bytes: int
    file_count: int
    total_bytes: int
    database_revision: str | None
    node_count: int
    subscription_count: int
    encrypted_field_count: int = Field(description="备份中加密字段的数量（不含明文）")
    contains_plaintext_credentials: bool
    pruned: list[str] = Field(description="因保留策略被删除的旧备份")
    sensitivity: str


class BackupPruneResult(BaseModel):
    """保留策略执行结果。"""

    removed: list[str]
    kept: list[str]
    retention_count: int


class BackupDeleteResult(BaseModel):
    """删除备份的结果。"""

    name: str
    removed_files: list[str]


class BackupVerificationRead(BaseModel):
    """备份校验结果。"""

    name: str
    valid: bool
    format_version: int
    database_revision: str | None
    file_count: int
    total_bytes: int
    has_config: bool
    contains_plaintext_credentials: bool
    encrypted_field_count: int
    encryption_verified: bool = Field(description="是否真实尝试解密了归档内的加密字段")
    key_fingerprint: str | None
    current_key_fingerprint: str | None
    warnings: list[str]


class RestoreRequest(BaseModel):
    """恢复请求。必须显式确认，避免误触发。"""

    confirm: bool = Field(default=False, description="必须显式传 true 才会执行恢复")
    pre_restore_backup: bool | None = Field(
        default=None, description="是否在恢复前自动创建还原前备份；缺省时使用服务端配置"
    )
    reason: str | None = Field(default=None, max_length=200, description="恢复原因（写入审计日志）")


class RestoreResultRead(BaseModel):
    """恢复结果（只有通过恢复后校验才会返回 success）。"""

    name: str
    status: str = Field(description="success / failed")
    restored_database: bool
    restored_config: bool
    database_revision: str | None
    schema_upgraded: bool = Field(description="是否对恢复后的数据库执行了迁移升级")
    node_count: int
    subscription_count: int
    encrypted_field_count: int
    pre_restore_backup: str | None
    duration_ms: int
    message: str
    warnings: list[str]


class BackupOperationRead(BaseModel):
    """一条独立审计记录（脱敏）。"""

    model_config = ConfigDict(extra="ignore")

    timestamp: str | None = None
    operation: str = Field(description="backup / verify / restore / delete / prune")
    status: str = Field(description="success / failed")
    trigger: str = Field(description="manual / restore")
    backup_name: str | None = None
    duration_ms: int | None = None
    message: str | None = None
    error: str | None = None
    details: dict[str, Any] | None = None


class BackupOperationListRead(BaseModel):
    """独立审计日志内容。"""

    items: list[BackupOperationRead]
    log_name: str = Field(description="审计日志文件名（位于日志目录，不随恢复被覆盖）")
    limit: int
