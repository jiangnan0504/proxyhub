"""第四阶段 B：定时任务与任务日志

为订阅增加自动刷新计划字段，并新建 ``task_runs`` 任务执行记录表。

* ``subscriptions.auto_refresh_enabled``（默认关闭）
* ``subscriptions.auto_refresh_interval_minutes``（刷新周期，分钟）
* ``subscriptions.next_refresh_at``（下一次计划刷新时间，带索引供调度器筛选）
* ``task_runs``：任务类型、关联订阅、触发来源、计划/开始/结束时间、耗时、
  最终状态、节点增删统计与**脱敏后**的摘要；不保存订阅地址、UUID、密码或密钥。

迁移安全：
* 纯加列 + 加表，不改变任何既有列，也不需要数据回填；
* 新增列都带默认值，已有数据升级后自动为"未启用自动刷新"；
* 不涉及加密密钥，因此已有数据的实例升级不受影响；
* downgrade 会删除 ``task_runs`` 与新增列（任务日志属于可丢弃的运维数据）。

Revision ID: 0004_task_scheduler
Revises: 0003_encrypt_credentials
Create Date: 2026-10-16
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_task_scheduler"
down_revision: str | None = "0003_encrypt_credentials"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "subscriptions",
        sa.Column(
            "auto_refresh_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )
    op.add_column(
        "subscriptions",
        sa.Column("auto_refresh_interval_minutes", sa.Integer(), nullable=True),
    )
    op.add_column(
        "subscriptions",
        sa.Column("next_refresh_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_subscriptions_next_refresh_at", "subscriptions", ["next_refresh_at"])

    op.create_table(
        "task_runs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("task_type", sa.String(length=32), nullable=False),
        sa.Column("subscription_id", sa.Integer(), nullable=True),
        sa.Column("subscription_name", sa.String(length=128), nullable=True),
        sa.Column("trigger", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("planned_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("added", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("updated", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("removed", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("duplicate", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("failed", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("node_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(
            ["subscription_id"], ["subscriptions.id"], ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_task_runs_task_type", "task_runs", ["task_type"])
    op.create_index("ix_task_runs_subscription_id", "task_runs", ["subscription_id"])
    op.create_index("ix_task_runs_status", "task_runs", ["status"])
    op.create_index("ix_task_runs_started_at", "task_runs", ["started_at"])


def downgrade() -> None:
    op.drop_index("ix_task_runs_started_at", table_name="task_runs")
    op.drop_index("ix_task_runs_status", table_name="task_runs")
    op.drop_index("ix_task_runs_subscription_id", table_name="task_runs")
    op.drop_index("ix_task_runs_task_type", table_name="task_runs")
    op.drop_table("task_runs")

    op.drop_index("ix_subscriptions_next_refresh_at", table_name="subscriptions")
    op.drop_column("subscriptions", "next_refresh_at")
    op.drop_column("subscriptions", "auto_refresh_interval_minutes")
    op.drop_column("subscriptions", "auto_refresh_enabled")