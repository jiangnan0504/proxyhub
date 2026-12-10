"""初始 schema：创建 app_meta 表

app_meta 仅记录实例自身的元信息（无业务数据），
用于确认迁移链路可用。

Revision ID: 0001_initial
Revises:
Create Date: 2026-10-15
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial"
down_revision: str | None = None
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "app_meta",
        sa.Column("key", sa.String(length=64), nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("key"),
    )

    app_meta = sa.table(
        "app_meta",
        sa.column("key", sa.String(length=64)),
        sa.column("value", sa.Text()),
        sa.column("updated_at", sa.DateTime(timezone=True)),
    )
    now = datetime.now(timezone.utc)
    op.bulk_insert(app_meta, [{"key": "initialized_at", "value": now.isoformat(), "updated_at": now}])


def downgrade() -> None:
    op.drop_table("app_meta")