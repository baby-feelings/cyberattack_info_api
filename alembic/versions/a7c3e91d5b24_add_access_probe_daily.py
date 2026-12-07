"""add access_probe_daily table (attack probe stats, Issue #588)

Revision ID: a7c3e91d5b24
Revises: d5a2b7e41c08
Create Date: 2026-12-08 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'a7c3e91d5b24'
down_revision: Union[str, Sequence[str], None] = 'd5a2b7e41c08'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        'access_probe_daily',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('day', sa.Date(), nullable=False),
        sa.Column('total', sa.Integer(), nullable=False),
        sa.Column('probes', sa.Integer(), nullable=False),
        sa.Column('paths', sa.JSON(), nullable=False),
        sa.Column('ips', sa.JSON(), nullable=False),
        sa.Column('ok_hits', sa.JSON(), nullable=False),
        sa.Column('ok_notified', sa.Integer(), nullable=False),
        sa.Column('anomaly_notified', sa.Boolean(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('day'),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_table('access_probe_daily')
