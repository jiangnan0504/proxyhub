"""VPS SSH 本地代理

为 vps_servers 增加 SOCKS5 / HTTP CONNECT 代理配置，用于直连 SSH
TCP 被阻断时经本地代理建立连接。代理密码仍使用加密列保存。

Revision ID: 0012_vps_ssh_proxy
Revises: 0011_node_enabled_override
Create Date: 2026-11-18
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0012_vps_ssh_proxy"
down_revision: str | None = "0011_node_enabled_override"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "vps_servers",
        sa.Column("proxy_enabled", sa.Boolean(), nullable=False, server_default=sa.text("0")),
    )
    op.add_column(
        "vps_servers",
        sa.Column(
            "proxy_type",
            sa.String(length=16),
            nullable=False,
            server_default="socks5",
        ),
    )
    op.add_column("vps_servers", sa.Column("proxy_host", sa.String(length=255), nullable=True))
    op.add_column("vps_servers", sa.Column("proxy_port", sa.Integer(), nullable=True))
    op.add_column(
        "vps_servers", sa.Column("proxy_username", sa.String(length=255), nullable=True)
    )
    op.add_column("vps_servers", sa.Column("proxy_password", sa.Text(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("vps_servers") as batch_op:
        batch_op.drop_column("proxy_password")
        batch_op.drop_column("proxy_username")
        batch_op.drop_column("proxy_port")
        batch_op.drop_column("proxy_host")
        batch_op.drop_column("proxy_type")
        batch_op.drop_column("proxy_enabled")
