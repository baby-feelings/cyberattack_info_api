"""add reopened_at to dependency_findings

解決した検知が再発したとき、最後に再発した日時を残す（検証合格率の計算に使う）。
これまでは、再発すると同じ行の resolved_at を空にするだけで、再発の記録が残らなかった。
既存の行は null（導入前の再発は、記録がないため数えない）。

Revision ID: d5a2b7e41c08
Revises: c4f1a9d27b30
Create Date: 2026-12-08 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd5a2b7e41c08'
down_revision: Union[str, Sequence[str], None] = 'c4f1a9d27b30'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        'dependency_findings',
        sa.Column('reopened_at', sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column('dependency_findings', 'reopened_at')
