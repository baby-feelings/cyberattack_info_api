"""要更新のイメージの GitHub Issue（起票と自動クローズ）。

共通の手順は `app.core.findings.issue_filing.IssueReporter`（Template Method）にある。
該当するリポジトリ自身に起票するため、ほかのリポジトリの名前は書かない。
"""
from typing import Any

from sqlalchemy.orm import Session

from app.core.findings.issue_filing import IssueReporter
from app.core.notifications.dashboard_links import DEPS_IMAGES
from app.core.types import CrawlerType
from app.posture.image_watch.models import RepoImage
from app.posture.image_watch.releases import ImageState

# 起票時のタイトル（Open Issue 検索の一致キーも兼ねる）
ISSUE_TITLE = "🐳 Docker イメージにセキュリティ修正があります (IMAGEWATCH)"


class ImageIssueReporter(IssueReporter):
    """IMAGEWATCH の Issue の起票とクローズ。"""

    source = CrawlerType.IMAGEWATCH
    issue_title = ISSUE_TITLE
    resolved_subject = "Docker イメージの更新"

    def file(self, rows: list[RepoImage]) -> None:
        """まだ書いていない内容を起票し、起票できた行に記録する。"""
        pending = [row for row in rows if row.needs_issue]
        filed = self.file_issues(
            [{"repo_full_name": row.repo_full_name, "row": row} for row in pending],
        )
        for row in pending:
            if row.repo_full_name in filed:
                row.issue_key = row.notice_key

    def format_body(self, findings: list[dict[str, Any]], timestamp: str) -> str:
        lines = "\n".join(self._line(finding["row"]) for finding in findings)
        return (
            f"compose ファイルの Docker イメージに、セキュリティ修正を含む新しい版があります"
            f"（{timestamp}）。更新したあとは、デプロイするまで本番に入りません。\n\n"
            f"{lines}\n\n---\n詳細: {DEPS_IMAGES.url()}"
        )

    @staticmethod
    def _line(row: RepoImage) -> str:
        return (
            f"- `{row.source_path}` の `{row.image}:{row.tag}` → **{row.recommended_version}**"
            f"（{row.fix_summary}）\n  リリース: {row.release_url}"
        )

    def unresolved_count(self, db: Session, full_name: str) -> int:
        return db.query(RepoImage).filter_by(
            repo_full_name=full_name, state=ImageState.OUTDATED,
        ).count()
