"""app.depscan.scan.crawler（DEPSCAN ジョブの組み立て）のテスト。"""
import os
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")



TEST_API_KEY = "test-api-key-for-pytest"
HEADERS = {"X-API-KEY": TEST_API_KEY}
_NOW = datetime.now(UTC)
_REPO = "app.core.github.repo.GitHubRepo"

from app.depscan.scan.crawler import fetch_and_scan_dependencies  # noqa: E402
from app.depscan.scan.manifests import CollectedDependencies  # noqa: E402


class TestFetchAndScanDependenciesDeduplication:
    """Issue #239: APScheduler・GitHub Actionsの二重トリガー対策。"""

    def test_skips_when_already_succeeded_recently(self, db_session):
        from datetime import datetime

        from app.crawler_logs.models import CrawlerLog

        db_session.add(CrawlerLog(
            crawler_type="DEPSCAN", status="success",
            started_at=datetime.now(UTC), finished_at=datetime.now(UTC),
            duration_seconds=1.0,
        ))
        db_session.commit()

        with patch("app.depscan.scan.crawler.collect_dependencies") as mock_collect:
            result = fetch_and_scan_dependencies()

        assert result == (0, 0, 0)
        mock_collect.assert_not_called()

    def test_force_bypasses_the_skip(self, db_session):
        from datetime import datetime

        from app.crawler_logs.models import CrawlerLog

        db_session.add(CrawlerLog(
            crawler_type="DEPSCAN", status="success",
            started_at=datetime.now(UTC), finished_at=datetime.now(UTC),
            duration_seconds=1.0,
        ))
        db_session.commit()

        with patch(
            "app.depscan.scan.crawler.collect_dependencies", return_value=CollectedDependencies(),
        ), patch(
            "app.depscan.scan.crawler.build_findings", return_value=[],
        ), patch("app.core.runner.crawler_runner.SessionLocal", return_value=db_session), \
           patch("app.depscan.scan.crawler.apply_reachability"), \
           patch("app.depscan.scan.crawler.notify_dependency_findings"), \
           patch("app.depscan.scan.crawler.DEPSCAN_ISSUES.file_issues"):
            db_session.close = MagicMock()
            new_count, resolved_count, repos_scanned = fetch_and_scan_dependencies(force=True)

        assert repos_scanned == 0


class TestFetchAndScanDependencies:
    def test_success_path(self, db_session):
        with patch(
            "app.depscan.scan.crawler.collect_dependencies",
            return_value=CollectedDependencies(
                {("PyPI", "pkg", "1.0.0"): [("u/r", "requirements.txt")]},
                {"u/r": "public"},
            ),
        ), patch(
            "app.depscan.scan.crawler.build_findings",
            return_value=[{
                "repo_full_name": "u/r", "ecosystem": "PyPI", "package_name": "pkg",
                "installed_version": "1.0.0", "osv_id": "GHSA-001", "severity": "HIGH",
                "cvss_score": 7.5, "summary": "vuln", "fixed_versions": [],
                "manifest_path": "requirements.txt", "detected_at": _NOW,
            }],
        ), patch("app.core.runner.crawler_runner.SessionLocal", return_value=db_session), \
           patch("app.depscan.scan.crawler.apply_reachability") as mock_reachability, \
           patch("app.depscan.scan.crawler.notify_dependency_findings") as mock_notify, \
           patch("app.depscan.scan.crawler.DEPSCAN_ISSUES.file_issues") as mock_file_issues:
            new_count, resolved_count, repos_scanned = fetch_and_scan_dependencies()

        assert new_count == 1
        assert repos_scanned == 1
        mock_reachability.assert_called_once()
        mock_notify.assert_called_once()
        mock_file_issues.assert_called_once()

    def test_delete_failure_does_not_fail_crawler(self, db_session):
        """保持期間超過の削除（delete_old_resolved）が失敗してもクローラー全体はエラーにならないこと。"""
        with patch(
            "app.depscan.scan.crawler.collect_dependencies", return_value=CollectedDependencies(),
        ), patch(
            "app.depscan.scan.crawler.build_findings", return_value=[],
        ), patch("app.core.runner.crawler_runner.SessionLocal", return_value=db_session), \
           patch("app.depscan.scan.crawler.apply_reachability"), \
           patch(
               "app.depscan.repository.DependencyFindingRepository.delete_old_resolved",
               side_effect=Exception("delete failed"),
           ), \
           patch("app.depscan.scan.crawler.notify_dependency_findings"), \
           patch("app.depscan.scan.crawler.DEPSCAN_ISSUES.file_issues"):
            new_count, resolved_count, repos_scanned = fetch_and_scan_dependencies()

        assert new_count == 0
        assert repos_scanned == 0

    def test_error_path_logs_and_notifies(self, db_session):
        with patch(
            "app.depscan.scan.crawler.collect_dependencies",
            side_effect=RuntimeError("GitHub API down"),
        ), patch("app.core.runner.crawler_runner.SessionLocal", return_value=db_session), \
           patch("app.core.runner.crawler_runner.notify_error") as mock_notify_error:
            import pytest
            with pytest.raises(RuntimeError):
                fetch_and_scan_dependencies()
        mock_notify_error.assert_called_once()


class TestInventorySaved:
    """依存の全量（SBOM用）がスキャンごとに保存されること。"""

    _DEPS = CollectedDependencies(
        {("PyPI", "pkg", "1.0.0"): [("u/r", "requirements.txt")]},
        {"u/r": "public"},
    )

    def _run(self, db_session):
        with patch("app.depscan.scan.crawler.collect_dependencies", return_value=self._DEPS), \
             patch("app.depscan.scan.crawler.build_findings", return_value=[]), \
             patch("app.core.runner.crawler_runner.SessionLocal", return_value=db_session), \
             patch("app.depscan.scan.crawler.apply_reachability"), \
             patch("app.depscan.scan.crawler.notify_dependency_findings"), \
             patch("app.depscan.scan.crawler.DEPSCAN_ISSUES.file_issues"):
            return fetch_and_scan_dependencies()

    def test_inventory_is_saved(self, db_session):
        from app.depscan.models import RepoDependency

        self._run(db_session)

        rows = db_session.query(RepoDependency).all()
        assert [(r.repo_full_name, r.package_name, r.version) for r in rows] == [
            ("u/r", "pkg", "1.0.0"),
        ]

    def test_inventory_failure_does_not_fail_crawler(self, db_session):
        with patch(
            "app.depscan.scan.crawler.RepoDependencyRepository.replace",
            side_effect=Exception("db error"),
        ):
            new_count, _, repos_scanned = self._run(db_session)

        assert new_count == 0
        assert repos_scanned == 1

    def test_inventory_failure_is_notified_to_the_admin(self, db_session):
        """ログだけでは気づけないため、管理者の Slack にエラーとして知らせる。"""
        with patch(
            "app.depscan.scan.crawler.RepoDependencyRepository.replace",
            side_effect=Exception("db error"),
        ), patch("app.depscan.scan.crawler.notify_error") as notify:
            self._run(db_session)

        notify.assert_called_once()
        crawler_type, message = notify.call_args.args
        assert crawler_type == "DEPSCAN"
        assert "SBOM" in message and "db error" in message

    def test_inventory_success_is_not_notified(self, db_session):
        with patch("app.depscan.scan.crawler.notify_error") as notify:
            self._run(db_session)
        notify.assert_not_called()


class TestUnmatchedKevCandidates:
    """Issue #695: OSV が依存に紐付けない KEV 勧告の候補を、スキャンごとに管理者へ知らせる。"""

    _DEPS = CollectedDependencies(
        {("npm", "vite", "8.3.4"): [("u/r", "package-lock.json")]},
        {"u/r": "public"},
    )
    _RECORD = {
        "repo_full_name": "u/r", "ecosystem": "npm", "package_name": "vite",
        "installed_version": "8.3.4", "osv_id": "GHSA-001", "severity": "HIGH",
        "cvss_score": 7.5, "summary": "vuln", "fixed_versions": [],
        "manifest_path": "package-lock.json", "detected_at": _NOW,
        "cve_ids": ["CVE-2026-1"],
    }

    def _run(self, db_session, *, find, notify):
        finder = MagicMock()
        finder.find = find
        with patch("app.depscan.scan.crawler.collect_dependencies", return_value=self._DEPS), \
             patch("app.depscan.scan.crawler.build_findings", return_value=[dict(self._RECORD)]), \
             patch("app.core.runner.crawler_runner.SessionLocal", return_value=db_session), \
             patch("app.depscan.scan.crawler.apply_reachability"), \
             patch("app.depscan.scan.crawler.notify_dependency_findings"), \
             patch("app.depscan.scan.crawler.DEPSCAN_ISSUES.file_issues"), \
             patch("app.depscan.scan.crawler.UnmatchedKevFinder", return_value=finder), \
             patch("app.depscan.scan.crawler.notify_unmatched_kev", notify):
            return fetch_and_scan_dependencies()

    def test_candidates_are_notified_and_detected_cves_are_excluded(self, db_session):
        find = MagicMock(return_value=["candidate"])
        notify = MagicMock()

        self._run(db_session, find=find, notify=notify)

        # 今回の検知にすでにある CVE は、候補にしない
        assert find.call_args.args[1] == {"CVE-2026-1"}
        notify.assert_called_once_with(["candidate"])

    def test_failure_does_not_fail_the_crawler(self, db_session):
        find = MagicMock(side_effect=Exception("osv down"))
        notify = MagicMock()

        new_count, _, repos_scanned = self._run(db_session, find=find, notify=notify)

        assert new_count == 1 and repos_scanned == 1
        # 確認に失敗したときは、候補なし（空）として扱い、通知関数は何も送らない
        notify.assert_called_once_with([])

    def test_notify_failure_does_not_fail_the_crawler(self, db_session):
        find = MagicMock(return_value=["candidate"])
        notify = MagicMock(side_effect=Exception("slack down"))

        new_count, _, _ = self._run(db_session, find=find, notify=notify)

        assert new_count == 1
