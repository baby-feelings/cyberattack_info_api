"""DEPSCAN 検知結果の GitHub Issue 管理（起票・追記・自動クローズ）。

起票・クローズの共通の手順は
`app.core.findings.issue_filing.IssueReporter`（Template Method）にあり、
ここには DEPSCAN 固有の差分（タイトル・本文・未解決の数え方）だけを置く。
DEPSCAN 全体のオーケストレーション（crawler.py）とは責務を分離する。

呼び出し元（crawler・user_scan・例外の同期）は、`DEPSCAN_ISSUES` の `file_issues`・
`close_resolved` を使う。
"""
from typing import Any

from sqlalchemy.orm import Session

from app.core.findings.finding_format import (
    format_malicious_section,
    format_package_lines,
    split_malicious,
)
from app.core.findings.issue_filing import IssueReporter
from app.core.notifications.dashboard_links import DEPS_SCAN
from app.core.types import CrawlerType
from app.depscan.models import DependencyFinding
from app.posture.finding_exceptions.matching import not_excepted
from app.posture.finding_exceptions.models import KIND_DEPENDENCY

# GitHub Issue自動起票時のタイトル（Open Issue検索の一致キーも兼ねる）
ISSUE_TITLE = "🚨 依存ライブラリの脆弱性が検出されました (DEPSCAN)"


class DepscanIssueReporter(IssueReporter):
    """DEPSCAN（依存ライブラリの脆弱性）の Issue の起票とクローズ。"""

    source = CrawlerType.DEPSCAN
    issue_title = ISSUE_TITLE
    resolved_subject = "依存ライブラリ脆弱性"

    def format_body(self, findings: list[dict[str, Any]], timestamp: str) -> str:
        malicious, others = split_malicious(findings)
        # 悪意あるパッケージは、脆弱性の一覧より前に、対応手順つきで示す
        malicious_section = (
            "\n".join(format_malicious_section(malicious)) + "\n\n" if malicious else ""
        )
        return (
            f"DEPSCAN が依存ライブラリの脆弱性を検知しました（{timestamp}）。\n\n"
            + malicious_section
            + "\n".join(format_package_lines(others))
            + f"\n\n---\n詳細: {DEPS_SCAN.url()}"
        )

    def unresolved_count(self, db: Session, full_name: str) -> int:
        # 例外（受容など）にした検知は、対応が要らないため、残りに数えない（Issue #403）
        return not_excepted(
            db.query(DependencyFinding).filter(
                DependencyFinding.repo_full_name == full_name,
                DependencyFinding.resolved_at.is_(None),
            ),
            KIND_DEPENDENCY,
        ).count()


DEPSCAN_ISSUES = DepscanIssueReporter()
