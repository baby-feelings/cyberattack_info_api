"""add repo_visibility to dependabot_pr_logs

非公開リポジトリのPRリンクは、GitHubにサインインしていないと404になる。画面で注記するため、
PR履歴に公開範囲（public/private）を持たせる。既存の行は、DEPSCAN の検知データ
（dependency_findings.repo_visibility）から補う（検知が無いリポジトリは null のまま）。

Revision ID: c4f1a9d27b30
Revises: b3e8f4a1c697
Create Date: 2026-12-08 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'c4f1a9d27b30'
down_revision: Union[str, Sequence[str], None] = 'b3e8f4a1c697'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        'dependabot_pr_logs',
        sa.Column('repo_visibility', sa.String(length=10), nullable=True),
    )
    # 既存の行は、検知データのリポジトリごとの公開範囲で補う
    op.execute(
        "UPDATE dependabot_pr_logs SET repo_visibility = ("
        "SELECT MAX(f.repo_visibility) FROM dependency_findings f "
        "WHERE f.repo_full_name = dependabot_pr_logs.repo_full_name)"
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column('dependabot_pr_logs', 'repo_visibility')
