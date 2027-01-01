"""add review_hits to access_probe_daily

Revision ID: c4e8a2d17f35
Revises: b9d3f1a6c204
Create Date: 2027-01-01

"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "c4e8a2d17f35"
down_revision: str | Sequence[str] | None = "b9d3f1a6c204"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """列を足す（既存の行は、空の一覧になる）。"""
    op.add_column(
        "access_probe_daily",
        sa.Column("review_hits", sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
    )


def downgrade() -> None:
    op.drop_column("access_probe_daily", "review_hits")
