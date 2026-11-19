"""admins get a session counter (ends old sessions); organisations get pending seats for renewals

Revision ID: c3d4e5f6a7b8
Revises: a1b2c3d4e5f6
"""
import sqlalchemy as sa
from alembic import op

revision = "c3d4e5f6a7b8"
down_revision = "a1b2c3d4e5f6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("admin_users") as b:
        b.add_column(sa.Column("session_epoch", sa.Integer, nullable=False, server_default="0"))
    with op.batch_alter_table("orgs") as b:
        b.add_column(sa.Column("pending_seats", sa.Integer, nullable=True))
        b.add_column(sa.Column("pending_from", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("orgs") as b:
        b.drop_column("pending_from")
        b.drop_column("pending_seats")
    with op.batch_alter_table("admin_users") as b:
        b.drop_column("session_epoch")
