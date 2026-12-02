"""update pins: the admin's per-PC update choice

Revision ID: b7c8d9e0f1a2
Revises: f7a8b9c0d1e2
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = 'b7c8d9e0f1a2'
down_revision: Union[str, Sequence[str], None] = 'f7a8b9c0d1e2'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "update_pins",
        sa.Column("device_id", sa.String(36), primary_key=True),
        sa.Column("org_id", sa.String(36), nullable=False),
        sa.Column("mode", sa.String(8), nullable=False),
        sa.Column("version", sa.String(40), nullable=False, server_default=""),
        sa.Column("set_by", sa.String(36), nullable=True),
        sa.Column("set_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_update_pins_org_id", "update_pins", ["org_id"])


def downgrade() -> None:
    op.drop_index("ix_update_pins_org_id", table_name="update_pins")
    op.drop_table("update_pins")
