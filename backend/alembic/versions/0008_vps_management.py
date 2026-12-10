"""VPS 管理、3x-ui 面板与证书元数据

新增四张表，不修改既有表：

* ``vps_servers``：SSH 连接信息（密码/私钥为密文）、TOFU 主机指纹、探活状态；
* ``vps_panels``：3x-ui 面板地址与凭据（密文）；
* ``vps_certificates``：证书元数据与到期时间，不含私钥；
* ``vps_operations``：安装/签发/续期等操作的幂等键、步骤进度与审计。

Revision ID: 0008_vps_management
Revises: 0007_admin_settings
Create Date: 2026-11-12
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008_vps_management"
down_revision: str | None = "0007_admin_settings"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "vps_servers",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("host", sa.String(length=255), nullable=False),
        sa.Column("ssh_port", sa.Integer(), nullable=False),
        sa.Column("ssh_user", sa.String(length=64), nullable=False),
        sa.Column("auth_method", sa.String(length=16), nullable=False),
        sa.Column("password", sa.Text(), nullable=True),
        sa.Column("private_key", sa.Text(), nullable=True),
        sa.Column("host_key_fingerprint", sa.String(length=128), nullable=True),
        sa.Column("host_key_algorithm", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_latency_ms", sa.Integer(), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("remark", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_vps_servers_name", "vps_servers", ["name"], unique=True)
    op.create_index("ix_vps_servers_host", "vps_servers", ["host"], unique=False)
    op.create_index("ix_vps_servers_status", "vps_servers", ["status"], unique=False)

    op.create_table(
        "vps_panels",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("server_id", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=True),
        sa.Column("scheme", sa.String(length=8), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("web_base_path", sa.String(length=128), nullable=False),
        sa.Column("access_mode", sa.String(length=16), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=True),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("password", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_login_ok", sa.Boolean(), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["server_id"], ["vps_servers.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_vps_panels_server_id", "vps_panels", ["server_id"], unique=False)
    op.create_index("ix_vps_panels_status", "vps_panels", ["status"], unique=False)

    op.create_table(
        "vps_certificates",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("server_id", sa.Integer(), nullable=False),
        sa.Column("panel_id", sa.Integer(), nullable=True),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("purpose", sa.String(length=16), nullable=False),
        sa.Column("mode", sa.String(length=16), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("cert_path", sa.String(length=512), nullable=False),
        sa.Column("key_path", sa.String(length=512), nullable=False),
        sa.Column("issuer", sa.String(length=255), nullable=True),
        sa.Column("not_before", sa.DateTime(timezone=True), nullable=True),
        sa.Column("not_after", sa.DateTime(timezone=True), nullable=True),
        sa.Column("fingerprint", sa.String(length=128), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("auto_renew", sa.Boolean(), nullable=False),
        sa.Column("last_renewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["server_id"], ["vps_servers.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["panel_id"], ["vps_panels.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_vps_certificates_server_id", "vps_certificates", ["server_id"], unique=False)
    op.create_index("ix_vps_certificates_panel_id", "vps_certificates", ["panel_id"], unique=False)
    op.create_index("ix_vps_certificates_domain", "vps_certificates", ["domain"], unique=False)
    op.create_index("ix_vps_certificates_status", "vps_certificates", ["status"], unique=False)

    op.create_table(
        "vps_operations",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("server_id", sa.Integer(), nullable=True),
        sa.Column("panel_id", sa.Integer(), nullable=True),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("idempotency_key", sa.String(length=64), nullable=True),
        sa.Column("params", sa.JSON(), nullable=False),
        sa.Column("steps", sa.JSON(), nullable=False),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["server_id"], ["vps_servers.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_vps_operations_server_id", "vps_operations", ["server_id"], unique=False)
    op.create_index("ix_vps_operations_panel_id", "vps_operations", ["panel_id"], unique=False)
    op.create_index("ix_vps_operations_action", "vps_operations", ["action"], unique=False)
    op.create_index("ix_vps_operations_status", "vps_operations", ["status"], unique=False)
    op.create_index(
        "ix_vps_operations_idempotency_key", "vps_operations", ["idempotency_key"], unique=True
    )


def downgrade() -> None:
    op.drop_index("ix_vps_operations_idempotency_key", table_name="vps_operations")
    op.drop_index("ix_vps_operations_status", table_name="vps_operations")
    op.drop_index("ix_vps_operations_action", table_name="vps_operations")
    op.drop_index("ix_vps_operations_panel_id", table_name="vps_operations")
    op.drop_index("ix_vps_operations_server_id", table_name="vps_operations")
    op.drop_table("vps_operations")

    op.drop_index("ix_vps_certificates_status", table_name="vps_certificates")
    op.drop_index("ix_vps_certificates_domain", table_name="vps_certificates")
    op.drop_index("ix_vps_certificates_panel_id", table_name="vps_certificates")
    op.drop_index("ix_vps_certificates_server_id", table_name="vps_certificates")
    op.drop_table("vps_certificates")

    op.drop_index("ix_vps_panels_status", table_name="vps_panels")
    op.drop_index("ix_vps_panels_server_id", table_name="vps_panels")
    op.drop_table("vps_panels")

    op.drop_index("ix_vps_servers_status", table_name="vps_servers")
    op.drop_index("ix_vps_servers_host", table_name="vps_servers")
    op.drop_index("ix_vps_servers_name", table_name="vps_servers")
    op.drop_table("vps_servers")