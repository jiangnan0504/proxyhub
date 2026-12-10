"""Cloudflare A 记录管理

新增两张表：

* ``cloudflare_connections``：单例连接配置，保存加密后的 API Token 与 Zone ID；
* ``cloudflare_operations``：批量修改审计，保存每条记录修改前后的值与结果。

纯加表迁移，不修改既有表，也不回填数据。

Revision ID: 0006_cloudflare
Revises: 0005_ddns
Create Date: 2026-11-03
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_cloudflare"
down_revision: str | None = "0005_ddns"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "cloudflare_connections",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("zone_name", sa.String(length=255), nullable=False),
        sa.Column("zone_id", sa.String(length=64), nullable=True),
        sa.Column("api_token", sa.Text(), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "cloudflare_operations",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("zone_name", sa.String(length=255), nullable=False),
        sa.Column("record_count", sa.Integer(), nullable=False),
        sa.Column("success_count", sa.Integer(), nullable=False),
        sa.Column("failed_count", sa.Integer(), nullable=False),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_cloudflare_operations_action", "cloudflare_operations", ["action"]
    )
    op.create_index(
        "ix_cloudflare_operations_status", "cloudflare_operations", ["status"]
    )


def downgrade() -> None:
    op.drop_index("ix_cloudflare_operations_status", table_name="cloudflare_operations")
    op.drop_index("ix_cloudflare_operations_action", table_name="cloudflare_operations")
    op.drop_table("cloudflare_operations")
    op.drop_table("cloudflare_connections")
