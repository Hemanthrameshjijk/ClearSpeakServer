"""the app activates itself and checks in: activation codes, devices, online licenses, grace days per organisation

Revision ID: d4e5f6a7b8c9
Revises: c3d4e5f6a7b8
"""
import sqlalchemy as sa
from alembic import op

revision = "d4e5f6a7b8c9"
down_revision = "c3d4e5f6a7b8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("orgs") as b:
        b.add_column(sa.Column("grace_days", sa.Integer, nullable=False, server_default="3"))
        b.add_column(sa.Column("agent_message", sa.String(500), nullable=False, server_default=""))
    with op.batch_alter_table("licenses") as b:
        b.add_column(sa.Column("online", sa.Boolean, nullable=False, server_default=sa.false()))
    op.create_table(
        "activation_codes",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("org_id", sa.String(36), sa.ForeignKey("orgs.id"), nullable=False),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("code_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("features", sa.JSON, nullable=False),
        sa.Column("days", sa.Integer, nullable=False),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("admin_users.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("device_id", sa.String(36), nullable=True),
    )
    op.create_table(
        "devices",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("org_id", sa.String(36), sa.ForeignKey("orgs.id"), nullable=False),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("license_id", sa.String(36), sa.ForeignKey("licenses.id"), nullable=False),
        sa.Column("device_code", sa.String(64), nullable=False),
        sa.Column("pubkey", sa.String(64), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("app_version", sa.String(40), nullable=False),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_ip", sa.String(64), nullable=False),
        sa.Column("last_ts", sa.Integer, nullable=False),
    )
    op.create_index("ix_devices_org", "devices", ["org_id"])
    op.create_index("ix_devices_license", "devices", ["license_id"])


def downgrade() -> None:
    op.drop_index("ix_devices_license", "devices")
    op.drop_index("ix_devices_org", "devices")
    op.drop_table("devices")
    op.drop_table("activation_codes")
    with op.batch_alter_table("licenses") as b:
        b.drop_column("online")
    with op.batch_alter_table("orgs") as b:
        b.drop_column("agent_message")
        b.drop_column("grace_days")
