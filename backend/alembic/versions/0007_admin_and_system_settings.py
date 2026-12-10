"""管理员账户与运行期系统设置

* ``admin_users``：唯一管理员，保存 scrypt 密码哈希与凭据版本；
* ``system_settings``：单例运行期配置，当前用于持久化 DoH 设置。

纯加表迁移，不修改既有表；旧部署仍可用环境变量管理员口令登录，
完成首次注册后数据库管理员生效。

Revision ID: 0007_admin_settings
Revises: 0006_cloudflare
Create Date: 2026-11-05
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_admin_settings"
down_revision: str | None = "0006_cloudflare"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "admin_users",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("credential_version", sa.Integer(), nullable=False),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_admin_users_username", "admin_users", ["username"], unique=True)

    op.create_table(
        "system_settings",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("doh_enabled", sa.Boolean(), nullable=False),
        sa.Column("doh_url", sa.String(length=512), nullable=False),
        sa.Column("doh_fallback_system_dns", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    op.drop_table("system_settings")
    op.drop_index("ix_admin_users_username", table_name="admin_users")
    op.drop_table("admin_users")
