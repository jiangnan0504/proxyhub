"""节点本地启停优先

为 nodes 增加 enabled_override。用户在节点管理中显式启停后，
面板同步不再覆盖该节点的 enabled 状态。

Revision ID: 0011_node_enabled_override
Revises: 0010_panel_node_sync
Create Date: 2026-11-13
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0011_node_enabled_override"
down_revision: str | None = "0010_panel_node_sync"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "nodes",
        sa.Column(
            "enabled_override",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )


def downgrade() -> None:
    with op.batch_alter_table("nodes") as batch_op:
        batch_op.drop_column("enabled_override")
