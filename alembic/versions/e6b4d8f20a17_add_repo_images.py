"""add repo_images table (Docker image watch)

Revision ID: e6b4d8f20a17
Revises: a7c3e91d5b24
Create Date: 2026-12-23 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'e6b4d8f20a17'
down_revision: Union[str, Sequence[str], None] = 'a7c3e91d5b24'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        'repo_images',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('repo_full_name', sa.String(length=255), nullable=False),
        sa.Column('source_path', sa.String(length=1000), nullable=False),
        sa.Column('image', sa.String(length=255), nullable=False),
        sa.Column('tag', sa.String(length=128), nullable=False),
        sa.Column('state', sa.String(length=20), nullable=False),
        sa.Column('recommended_version', sa.String(length=50), nullable=True),
        sa.Column('release_url', sa.String(length=500), nullable=True),
        sa.Column('cve_ids', sa.JSON(), nullable=False),
        sa.Column('notified_key', sa.String(length=100), nullable=True),
        sa.Column('issue_key', sa.String(length=100), nullable=True),
        sa.Column('checked_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'repo_full_name', 'source_path', 'image', 'tag', name='uq_repo_images',
        ),
    )
    op.create_index('ix_repo_images_repo', 'repo_images', ['repo_full_name'])


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index('ix_repo_images_repo', table_name='repo_images')
    op.drop_table('repo_images')
