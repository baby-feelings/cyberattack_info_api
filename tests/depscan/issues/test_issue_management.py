"""app.depscan.issues.issue_management（DEPSCAN の GitHub Issue 自動起票・自動クローズ）のテスト。

app.depscan.scan.crawler から切り出したモジュール。元は tests/depscan/test_depscan.py の
TestFileGithubIssues・TestCloseResolvedRepoIssues としてテストされていたものを、
モジュール分割に合わせて移動した（アサーション内容は変更していない）。
"""
import os
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")

import httpx  # noqa: E402

from app.depscan.issues.issue_management import DEPSCAN_ISSUES  # noqa: E402
from app.depscan.models import DependencyFinding  # noqa: E402

_NOW = datetime.now(UTC)


_REPO = "app.core.github.repo.GitHubRepo"


def _make_finding(db_session, **kwargs) -> DependencyFinding:
    defaults = {
        "repo_full_name": "baby-feelings/app-two",
        "ecosystem": "PyPI",
        "package_name": "cryptography",
        "installed_version": "3.4.7",
        "osv_id": "GHSA-test-0001",
        "severity": "HIGH",
        "cvss_score": 7.5,
        "summary": "Test vulnerability",
        "fixed_versions": ["3.4.8"],
        "manifest_path": "requirements.txt",
        "detected_at": _NOW,
        "resolved_at": None,
    }
    defaults.update(kwargs)
    record = DependencyFinding(**defaults)
    db_session.add(record)
    db_session.commit()
    return record


class TestFileGithubIssues:
    def _finding(self, **kwargs):
        base = {
            "repo_full_name": "baby-feelings/app-two",
            "package_name": "cryptography",
            "installed_version": "3.4.7",
            "severity": "HIGH",
            "fixed_versions": ["3.4.8"],
            "osv_id": "GHSA-001",
        }
        base.update(kwargs)
        return base

    # 実際の GitHub API 呼び出し（find_open_issue/create_issue/add_issue_comment）は
    # 共通処理として app.core.findings.issue_filing に切り出されているため、モックはそちら側を
    # 対象にする（app.depscan.issues.issue_management はドメイン固有のタイトル・本文整形の
    # みを担い、呼び出しは file_or_update_repo_issues 経由になったため）

    def test_does_nothing_when_no_new_findings(self):
        with patch(f"{_REPO}.find_open_issue", autospec=True) as mock_find:
            DEPSCAN_ISSUES.file_issues([])
        mock_find.assert_not_called()

    def test_creates_issue_when_none_open(self):
        with patch(f"{_REPO}.find_open_issue", autospec=True, return_value=None), \
             patch(f"{_REPO}.create_issue", autospec=True) as mock_create, \
             patch(f"{_REPO}.add_issue_comment", autospec=True) as mock_comment:
            DEPSCAN_ISSUES.file_issues([self._finding()])
        mock_create.assert_called_once()
        args = mock_create.call_args[0]
        assert args[0].full_name == "baby-feelings/app-two"
        assert "cryptography" in args[2]
        mock_comment.assert_not_called()

    def test_comments_on_existing_open_issue(self):
        with patch(f"{_REPO}.find_open_issue", autospec=True, return_value=7), \
             patch(f"{_REPO}.create_issue", autospec=True) as mock_create, \
             patch(f"{_REPO}.add_issue_comment", autospec=True) as mock_comment:
            DEPSCAN_ISSUES.file_issues([self._finding()])
        mock_comment.assert_called_once()
        assert mock_comment.call_args[0][1] == 7
        mock_create.assert_not_called()

    def test_groups_by_repo(self):
        findings = [
            self._finding(repo_full_name="u/a", osv_id="GHSA-a"),
            self._finding(repo_full_name="u/b", osv_id="GHSA-b"),
        ]
        with patch(f"{_REPO}.find_open_issue", autospec=True, return_value=None), \
             patch(f"{_REPO}.create_issue", autospec=True) as mock_create, \
             patch(f"{_REPO}.add_issue_comment", autospec=True):
            DEPSCAN_ISSUES.file_issues(findings)
        assert mock_create.call_count == 2

    def test_http_error_does_not_raise(self):
        """権限不足等でIssue作成が失敗しても、DEPSCAN全体を失敗させない。"""
        with patch(
            f"{_REPO}.find_open_issue", autospec=True,
            side_effect=httpx.HTTPStatusError("403", request=MagicMock(), response=MagicMock()),
        ):
            DEPSCAN_ISSUES.file_issues([self._finding()])  # 例外を送出しないことを確認


class TestCloseResolvedRepoIssues:
    def test_closes_issue_when_no_unresolved_findings_remain(self, db_session):
        """候補リポジトリに未解決findingが0件なら、Open issueを見つけてクローズする。"""
        with patch(f"{_REPO}.find_open_issue", autospec=True, return_value=7), \
             patch(f"{_REPO}.add_issue_comment", autospec=True) as mock_comment, \
             patch(f"{_REPO}.close_issue", autospec=True) as mock_close:
            DEPSCAN_ISSUES.close_resolved(db_session, {"baby-feelings/app-two"})

        mock_comment.assert_called_once()
        assert mock_comment.call_args[0][0].full_name == "baby-feelings/app-two"
        assert mock_comment.call_args[0][1] == 7
        mock_close.assert_called_once()
        assert mock_close.call_args[0][0].full_name == "baby-feelings/app-two"
        assert mock_close.call_args[0][1] == 7

    def test_does_not_close_when_unresolved_findings_remain(self, db_session):
        """候補リポジトリに未解決findingが1件でも残っていればクローズしない。"""
        _make_finding(db_session, resolved_at=None)  # 未解決のまま残っている

        with patch(f"{_REPO}.find_open_issue", autospec=True) as mock_find, \
             patch(f"{_REPO}.close_issue", autospec=True) as mock_close:
            DEPSCAN_ISSUES.close_resolved(db_session, {"baby-feelings/app-two"})

        mock_find.assert_not_called()
        mock_close.assert_not_called()

    def test_does_nothing_when_no_open_issue_exists(self, db_session):
        with patch(f"{_REPO}.find_open_issue", autospec=True, return_value=None), \
             patch(f"{_REPO}.close_issue", autospec=True) as mock_close:
            DEPSCAN_ISSUES.close_resolved(db_session, {"baby-feelings/app-two"})

        mock_close.assert_not_called()

    def test_empty_candidate_repos_does_not_query_github(self, db_session):
        with patch(f"{_REPO}.find_open_issue", autospec=True) as mock_find:
            DEPSCAN_ISSUES.close_resolved(db_session, set())

        mock_find.assert_not_called()

    def test_http_error_does_not_raise(self, db_session):
        """権限不足等でクローズが失敗しても、DEPSCAN全体を失敗させない。"""
        with patch(
            f"{_REPO}.find_open_issue", autospec=True,
            side_effect=httpx.HTTPStatusError("403", request=MagicMock(), response=MagicMock()),
        ):
            DEPSCAN_ISSUES.close_resolved(db_session, {"baby-feelings/app-two"})  # 例外を送出しない


class TestMaliciousPackageIssueBody:
    def _finding(self, **kwargs):
        base = {
            "repo_full_name": "baby-feelings/app-two",
            "package_name": "evil-pkg",
            "installed_version": "1.0.0",
            "severity": "CRITICAL",
            "fixed_versions": [],
            "osv_id": "MAL-2026-1",
        }
        base.update(kwargs)
        return base

    def test_issue_body_puts_malicious_section_with_steps_before_the_list(self):
        findings = [
            self._finding(package_name="cryptography", osv_id="GHSA-001", severity="HIGH"),
            self._finding(),
        ]
        with patch(f"{_REPO}.find_open_issue", autospec=True, return_value=None), \
             patch(f"{_REPO}.create_issue", autospec=True) as mock_create:
            DEPSCAN_ISSUES.file_issues(findings)

        body = mock_create.call_args[0][2]
        assert "悪意あるパッケージを検知" in body
        assert "対応手順" in body
        assert body.index("対応手順") < body.index("cryptography")

    def test_issue_body_without_malicious_has_no_malicious_section(self):
        with patch(f"{_REPO}.find_open_issue", autospec=True, return_value=None), \
             patch(f"{_REPO}.create_issue", autospec=True) as mock_create:
            DEPSCAN_ISSUES.file_issues([self._finding(osv_id="GHSA-001", severity="HIGH")])

        assert "悪意あるパッケージ" not in mock_create.call_args[0][2]
