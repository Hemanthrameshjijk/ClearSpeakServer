"""on-prem Admin Servers: editions, server activation codes, deployments (Cloud side) and the cloud link (on-prem side)

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
"""
import sqlalchemy as sa
from alembic import op

revision = "e5f6a7b8c9d0"
down_revision = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("orgs") as b:
        b.add_column(sa.Column("edition", sa.String(12), nullable=False, server_default="cloud"))
        b.add_column(sa.Column("token_days", sa.Integer, nullable=False, server_default="90"))
        b.add_column(sa.Column("cert_days", sa.Integer, nullable=False, server_default="30"))
    op.create_table(
        "server_activation_codes",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("org_id", sa.String(36), sa.ForeignKey("orgs.id"), nullable=False),
        sa.Column("code_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("admin_users.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("deployment_id", sa.String(36), nullable=True),
    )
    op.create_table(
        "deployments",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("org_id", sa.String(36), sa.ForeignKey("orgs.id"), nullable=False),
        sa.Column("pubkey", sa.String(64), nullable=False, unique=True),
        sa.Column("hostname", sa.String(200), nullable=False, server_default=""),
        sa.Column("version", sa.String(40), nullable=False, server_default=""),
        sa.Column("status", sa.String(20), nullable=False, server_default="active"),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_checkin_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_ip", sa.String(64), nullable=False, server_default=""),
        sa.Column("last_ts", sa.Integer, nullable=False, server_default="0"),
        sa.Column("seats_used", sa.Integer, nullable=False, server_default="0"),
        sa.Column("users", sa.Integer, nullable=False, server_default="0"),
        sa.Column("devices_online", sa.Integer, nullable=False, server_default="0"),
        sa.Column("health", sa.JSON, nullable=False),
        sa.Column("cert_exp", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_deployments_org", "deployments", ["org_id"])
    op.create_table(
        "cloud_link",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("cloud_url", sa.String(300), nullable=False, server_default=""),
        sa.Column("deployment_id", sa.String(36), nullable=False, server_default=""),
        sa.Column("org_id", sa.String(36), nullable=False, server_default=""),
        sa.Column("status", sa.String(20), nullable=False, server_default="new"),
        sa.Column("chain", sa.JSON, nullable=False),
        sa.Column("cert_exp", sa.DateTime(timezone=True), nullable=True),
        sa.Column("entitlement", sa.JSON, nullable=False),
        sa.Column("message", sa.String(500), nullable=False, server_default=""),
        sa.Column("last_checkin_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.String(500), nullable=False, server_default=""),
        sa.Column("last_ts", sa.Integer, nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_table("cloud_link")
    op.drop_index("ix_deployments_org", table_name="deployments")
    op.drop_table("deployments")
    op.drop_table("server_activation_codes")
    with op.batch_alter_table("orgs") as b:
        b.drop_column("cert_days")
        b.drop_column("token_days")
        b.drop_column("edition")
