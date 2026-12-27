"""add running_image_reports table and running columns on repo_images

Revision ID: b9d3f1a6c204
Revises: e6b4d8f20a17
Create Date: 2026-12-27 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'b9d3f1a6c204'
down_revision: Union[str, Sequence[str], None] = 'e6b4d8f20a17'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        'running_image_reports',
        sa.Column('repo_full_name', sa.String(length=255), nullable=False),
        sa.Column('compose_path', sa.String(length=500), nullable=False),
        sa.Column('services', sa.JSON(), nullable=False),
        sa.Column('received_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('repo_full_name', 'compose_path'),
    )
    op.add_column('repo_images', sa.Column('running_state', sa.String(length=20), nullable=True))
    op.add_column('repo_images', sa.Column('running_tag', sa.String(length=128), nullable=True))
    op.add_column(
        'repo_images', sa.Column('running_notified_key', sa.String(length=150), nullable=True),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column('repo_images', 'running_notified_key')
    op.drop_column('repo_images', 'running_tag')
    op.drop_column('repo_images', 'running_state')
    op.drop_table('running_image_reports')
