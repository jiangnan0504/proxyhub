"""面板节点稳定关联与对外节点地址

为 nodes 增加面板来源字段，并为 vps_servers 增加节点对外域名/地址。
现有节点默认 sync_state=manual，不会与任何面板自动关联。

Revision ID: 0010_panel_node_sync
Revises: 0009_deepseek_settings
Create Date: 2026-11-13
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0010_panel_node_sync"
down_revision: str | None = "0009_deepseek_settings"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("vps_servers", sa.Column("node_host", sa.String(length=255), nullable=True))

    op.add_column("nodes", sa.Column("panel_id", sa.Integer(), nullable=True))
    op.add_column("nodes", sa.Column("inbound_id", sa.Integer(), nullable=True))
    op.add_column("nodes", sa.Column("client_email", sa.String(length=255), nullable=True))
    op.add_column(
        "nodes",
        sa.Column("sync_state", sa.String(length=16), nullable=False, server_default="manual"),
    )
    op.add_column("nodes", sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_nodes_panel_id", "nodes", ["panel_id"], unique=False)
    op.create_index("ix_nodes_inbound_id", "nodes", ["inbound_id"], unique=False)
    op.create_index("ix_nodes_sync_state", "nodes", ["sync_state"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_nodes_sync_state", table_name="nodes")
    op.drop_index("ix_nodes_inbound_id", table_name="nodes")
    op.drop_index("ix_nodes_panel_id", table_name="nodes")
    with op.batch_alter_table("nodes") as batch_op:
        batch_op.drop_column("last_synced_at")
        batch_op.drop_column("sync_state")
        batch_op.drop_column("client_email")
        batch_op.drop_column("inbound_id")
        batch_op.drop_column("panel_id")
    with op.batch_alter_table("vps_servers") as batch_op:
        batch_op.drop_column("node_host")
