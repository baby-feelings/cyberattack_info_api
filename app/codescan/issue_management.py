"""CODESCAN 検知結果の GitHub Issue 自動起票。

DEPSCAN と同じ「1リポジトリにつき常に1つの Open Issue に集約する」設計で、共通の手順は
`app.core.findings.issue_filing.IssueReporter`（Template Method）にある。
ここには CODESCAN 固有の差分
（タイトル・本文・未解決の数え方）だけを置き、CODESCAN 専用の固定タイトル文字列で
DEPSCAN の Issue と混同しないようにする。

クローズ（`CODESCAN_ISSUES.close_resolved`）は、スキャンのたびに、全ツールの検査に成功したリポジトリで、
「対応が必要な検知（受容などの例外を除く）が0件か」で判定する。ツールが一部でも失敗した
リポジトリは、検知が減ったのではなく検査できなかっただけのため、判定の対象にしない。
"""
from typing import Any

from sqlalchemy.orm import Session

from app.codescan.models import CodeFinding
from app.core.findings.issue_filing import IssueReporter
from app.core.notifications.dashboard_links import CODE_SCAN
from app.core.types import CrawlerType
from app.posture.finding_exceptions.matching import not_excepted
from app.posture.finding_exceptions.models import KIND_CODE

# GitHub Issue自動起票時のタイトル（Open Issue検索の一致キーも兼ねる）。
# DEPSCANのIssueタイトル（"依存ライブラリの脆弱性が検出されました (DEPSCAN)"）と
# 混同しないよう、CODESCAN専用の固定文字列にする
ISSUE_TITLE = "🔎 自アプリのコード脆弱性が検出されました (CODESCAN)"

# 重大度の表示順（数値が小さいほど深刻）
_SEVERITY_ORDER: dict[str, int] = {"ERROR": 0, "WARNING": 1, "INFO": 2}


def _severity_rank(severity: str) -> int:
    return _SEVERITY_ORDER.get(severity.upper(), len(_SEVERITY_ORDER))


def _finding_sort_key(f: dict[str, Any]) -> tuple[int, str, int]:
    """重大度が高い順、次にファイルパス、行番号の順。"""
    return (_severity_rank(f.get("severity", "")), f["file_path"], f["line_start"])


def _format_finding_lines(findings: list[dict[str, Any]]) -> list[str]:
    """1リポジトリ分の CodeFinding 相当の辞書を、重大度が高い順に整形する。"""
    lines = []
    for finding in sorted(findings, key=_finding_sort_key):
        cvss = finding.get("cvss_score")
        cvss_text = f"CVSS {cvss:.1f}" if cvss is not None else "CVSS未算出"
        lines.append(
            f"• `{finding['file_path']}:{finding['line_start']}` "
            f"[{finding.get('severity', 'N/A')}] {cvss_text} — "
            f"{finding.get('rule_id', '')}: {finding.get('message', '')}"
        )
    return lines


class CodescanIssueReporter(IssueReporter):
    """CODESCAN（自アプリのコード脆弱性）の Issue の起票とクローズ。"""

    source = CrawlerType.CODESCAN
    issue_title = ISSUE_TITLE
    resolved_subject = "コードの指摘"

    def format_body(self, findings: list[dict[str, Any]], timestamp: str) -> str:
        return (
            f"CODESCAN（Semgrep静的解析）が自アプリのコード脆弱性を検知しました"
            f"（{timestamp}）。\n\n"
            + "\n".join(_format_finding_lines(findings))
            + f"\n\n---\n詳細: {CODE_SCAN.url()}"
        )

    def unresolved_count(self, db: Session, full_name: str) -> int:
        # 例外（受容・誤検知・影響なし）にした検知は、対応が要らないため、残りに数えない
        return not_excepted(
            db.query(CodeFinding).filter(
                CodeFinding.repo_full_name == full_name, CodeFinding.resolved_at.is_(None),
            ),
            KIND_CODE,
        ).count()


CODESCAN_ISSUES = CodescanIssueReporter()
