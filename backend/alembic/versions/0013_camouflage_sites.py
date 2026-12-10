"""add camouflage sites

Revision ID: 0013_camouflage_sites
Revises: 0012_vps_ssh_proxy
Create Date: 2026-11-23
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0013_camouflage_sites"
down_revision = "0012_vps_ssh_proxy"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "vps_camouflage_sites",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("server_id", sa.Integer(), nullable=False),
        sa.Column("certificate_id", sa.Integer(), nullable=False),
        sa.Column("panel_id", sa.Integer(), nullable=True),
        sa.Column("reality_inbound_id", sa.Integer(), nullable=True),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("local_port", sa.Integer(), nullable=False),
        sa.Column("root_dir", sa.String(length=512), nullable=False),
        sa.Column("config_path", sa.String(length=512), nullable=False),
        sa.Column("site_title", sa.String(length=120), nullable=False),
        sa.Column("site_description", sa.String(length=500), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("reality_bound", sa.Boolean(), nullable=False),
        sa.Column("certificate_fingerprint", sa.String(length=128), nullable=True),
        sa.Column("response_status", sa.Integer(), nullable=True),
        sa.Column("response_sha256", sa.String(length=64), nullable=True),
        sa.Column("public_ip", sa.String(length=64), nullable=True),
        sa.Column("resolved_ips", sa.JSON(), nullable=False),
        sa.Column("verification", sa.JSON(), nullable=False),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["certificate_id"], ["vps_certificates.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["panel_id"], ["vps_panels.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["server_id"], ["vps_servers.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_vps_camouflage_sites_certificate_id"),
        "vps_camouflage_sites",
        ["certificate_id"],
        unique=True,
    )
    op.create_index(
        op.f("ix_vps_camouflage_sites_domain"),
        "vps_camouflage_sites",
        ["domain"],
        unique=False,
    )
    op.create_index(
        op.f("ix_vps_camouflage_sites_panel_id"),
        "vps_camouflage_sites",
        ["panel_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_vps_camouflage_sites_server_id"),
        "vps_camouflage_sites",
        ["server_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_vps_camouflage_sites_status"),
        "vps_camouflage_sites",
        ["status"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        op.f("ix_vps_camouflage_sites_status"), table_name="vps_camouflage_sites"
    )
    op.drop_index(
        op.f("ix_vps_camouflage_sites_server_id"), table_name="vps_camouflage_sites"
    )
    op.drop_index(
        op.f("ix_vps_camouflage_sites_panel_id"), table_name="vps_camouflage_sites"
    )
    op.drop_index(
        op.f("ix_vps_camouflage_sites_domain"), table_name="vps_camouflage_sites"
    )
    op.drop_index(
        op.f("ix_vps_camouflage_sites_certificate_id"),
        table_name="vps_camouflage_sites",
    )
    op.drop_table("vps_camouflage_sites")
