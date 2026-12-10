"""第二阶段：节点与机场订阅

新增 nodes、subscriptions、node_subscriptions 三张表。

Revision ID: 0002_nodes_subscriptions
Revises: 0001_initial
Create Date: 2026-10-15
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_nodes_subscriptions"
down_revision: str | None = "0001_initial"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "subscriptions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("1")),
        sa.Column("last_refresh_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_refresh_status", sa.String(length=16), nullable=False, server_default="never"),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("node_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("last_added", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("last_updated", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("last_removed", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("last_duplicate", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("last_failed", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_subscriptions_name", "subscriptions", ["name"])
    op.create_index("ix_subscriptions_enabled", "subscriptions", ["enabled"])
    op.create_index("ix_subscriptions_last_refresh_status", "subscriptions", ["last_refresh_status"])

    op.create_table(
        "nodes",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("protocol", sa.String(length=24), nullable=False),
        sa.Column("server", sa.String(length=255), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("params", sa.JSON(), nullable=False),
        sa.Column("remark", sa.Text(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("1")),
        sa.Column("origin", sa.String(length=16), nullable=False, server_default="manual"),
        sa.Column("manual_override", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_nodes_protocol", "nodes", ["protocol"])
    op.create_index("ix_nodes_server", "nodes", ["server"])
    op.create_index("ix_nodes_enabled", "nodes", ["enabled"])
    op.create_index("ix_nodes_origin", "nodes", ["origin"])
    op.create_index("ix_nodes_fingerprint", "nodes", ["fingerprint"], unique=True)

    op.create_table(
        "node_subscriptions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("node_id", sa.Integer(), nullable=False),
        sa.Column("subscription_id", sa.Integer(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["node_id"], ["nodes.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["subscription_id"], ["subscriptions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("node_id", "subscription_id", name="uq_node_subscription"),
    )
    op.create_index("ix_node_subscriptions_node_id", "node_subscriptions", ["node_id"])
    op.create_index("ix_node_subscriptions_subscription_id", "node_subscriptions", ["subscription_id"])


def downgrade() -> None:
    op.drop_index("ix_node_subscriptions_subscription_id", table_name="node_subscriptions")
    op.drop_index("ix_node_subscriptions_node_id", table_name="node_subscriptions")
    op.drop_table("node_subscriptions")

    op.drop_index("ix_nodes_fingerprint", table_name="nodes")
    op.drop_index("ix_nodes_origin", table_name="nodes")
    op.drop_index("ix_nodes_enabled", table_name="nodes")
    op.drop_index("ix_nodes_server", table_name="nodes")
    op.drop_index("ix_nodes_protocol", table_name="nodes")
    op.drop_table("nodes")

    op.drop_index("ix_subscriptions_last_refresh_status", table_name="subscriptions")
    op.drop_index("ix_subscriptions_enabled", table_name="subscriptions")
    op.drop_index("ix_subscriptions_name", table_name="subscriptions")
    op.drop_table("subscriptions")