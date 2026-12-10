"""第四阶段 D：DDNS 记录

新建 ``ddns_records`` 表，并为 ``task_runs`` 增加 DDNS 任务关联字段：

* ``ddns_records``：provider、域名、记录类型（本阶段只允许 A）、TTL、
  公网地址来源（手工 / 探测）、加密的探测地址与 provider 凭据、
  自动同步计划与最近一次同步结果；
* ``task_runs.ddns_record_id`` / ``ddns_record_name``：与订阅任务日志共用同一张表，
  记录被删除后保留历史（``ON DELETE SET NULL``）。

迁移安全：
* 纯加表 + 加列，不改变既有列，不需要数据回填；
* 新增列都允许 NULL，已有任务记录升级后保持原样；
* ``ddns_records`` 为空表，不涉及加密密钥，升级不受影响。

Revision ID: 0005_ddns
Revises: 0004_task_scheduler
Create Date: 2026-10-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_ddns"
down_revision: str | None = "0004_task_scheduler"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "ddns_records",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("record_type", sa.String(length=8), nullable=False),
        sa.Column("ttl", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("ip_source", sa.String(length=16), nullable=False),
        sa.Column("manual_ip", sa.String(length=45), nullable=True),
        sa.Column("probe_url", sa.Text(), nullable=True),
        sa.Column("provider_config", sa.JSON(), nullable=False),
        sa.Column("auto_sync_enabled", sa.Boolean(), nullable=False),
        sa.Column("sync_interval_minutes", sa.Integer(), nullable=True),
        sa.Column("next_sync_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_ip", sa.String(length=45), nullable=True),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_status", sa.String(length=16), nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("last_duration_ms", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "provider", "domain", "record_type", name="uq_ddns_records_provider_domain_type"
        ),
    )
    op.create_index("ix_ddns_records_provider", "ddns_records", ["provider"])
    op.create_index("ix_ddns_records_domain", "ddns_records", ["domain"])
    op.create_index("ix_ddns_records_enabled", "ddns_records", ["enabled"])
    op.create_index("ix_ddns_records_next_sync_at", "ddns_records", ["next_sync_at"])
    op.create_index("ix_ddns_records_last_status", "ddns_records", ["last_status"])

    # SQLite 不支持 ALTER TABLE ADD CONSTRAINT，因此用 batch 模式重建 task_runs。
    # 重建会一并保留原有的列、索引与 subscriptions 外键。
    with op.batch_alter_table("task_runs") as batch:
        batch.add_column(sa.Column("ddns_record_id", sa.Integer(), nullable=True))
        batch.add_column(
            sa.Column("ddns_record_name", sa.String(length=128), nullable=True)
        )
        batch.create_foreign_key(
            "fk_task_runs_ddns_record_id",
            "ddns_records",
            ["ddns_record_id"],
            ["id"],
            ondelete="SET NULL",
        )
    op.create_index("ix_task_runs_ddns_record_id", "task_runs", ["ddns_record_id"])


def downgrade() -> None:
    op.drop_index("ix_task_runs_ddns_record_id", table_name="task_runs")
    # SQLite 的 DROP COLUMN 不接受带外键约束的列，因此用 batch 重建 task_runs。
    with op.batch_alter_table("task_runs") as batch:
        batch.drop_constraint("fk_task_runs_ddns_record_id", type_="foreignkey")
        batch.drop_column("ddns_record_name")
        batch.drop_column("ddns_record_id")

    op.drop_index("ix_ddns_records_last_status", table_name="ddns_records")
    op.drop_index("ix_ddns_records_next_sync_at", table_name="ddns_records")
    op.drop_index("ix_ddns_records_enabled", table_name="ddns_records")
    op.drop_index("ix_ddns_records_domain", table_name="ddns_records")
    op.drop_index("ix_ddns_records_provider", table_name="ddns_records")
    op.drop_table("ddns_records")