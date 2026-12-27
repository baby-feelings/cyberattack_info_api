"""app.codescan.crawler（CODESCAN の走査の組み立て）のテスト。"""
import os
from datetime import UTC, datetime

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("GITHUB_USERNAME", "test-github-user")

import subprocess
from unittest.mock import patch

from app.codescan.crawler import (  # noqa: E402
    ScanRecords,
    _run_codescan_body,
    fetch_and_scan_code,
    scan_repo,
)
from app.codescan.models import CodeFinding  # noqa: E402
from app.core.runner.crawler_runner import CrawlCounters  # noqa: E402
from tests.codescan.support import (  # noqa: E402
    SAMPLE_GITLEAKS_JSON,
    SAMPLE_SEMGREP_JSON,
    make_tarball,
)

_NOW = datetime.now(UTC)

_REPO = "app.core.github.repo.GitHubRepo"


class TestScanRepo:
    def test_downloads_extracts_runs_semgrep_and_gitleaks_and_parses(self):
        tarball = make_tarball({"app/main.py": "x = 1"}, top_dir="owner-repo-sha")
        with patch(f"{_REPO}.tarball", return_value=tarball), \
             patch("app.codescan.scanners.SemgrepScanner.run", return_value=SAMPLE_SEMGREP_JSON), \
             patch("app.codescan.scanners.GitleaksScanner.run", return_value=SAMPLE_GITLEAKS_JSON):
            records = scan_repo("owner/repo", "main", "token")
        assert len(records) == 2
        tools = {r["tool"] for r in records}
        assert tools == {"semgrep", "gitleaks"}
        assert all(r["repo_full_name"] == "owner/repo" for r in records)

    def test_gitleaks_failure_does_not_lose_semgrep_results(self):
        tarball = make_tarball({"app/main.py": "x = 1"}, top_dir="owner-repo-sha")
        with patch(f"{_REPO}.tarball", return_value=tarball), \
             patch("app.codescan.scanners.SemgrepScanner.run", return_value=SAMPLE_SEMGREP_JSON), \
             patch(
                 "app.codescan.scanners.GitleaksScanner.run",
                 side_effect=subprocess.TimeoutExpired(cmd="gitleaks", timeout=120),
             ):
            records = scan_repo("owner/repo", "main", "token")
        assert len(records) == 1
        assert records[0]["tool"] == "semgrep"

    def test_semgrep_failure_does_not_lose_gitleaks_results(self):
        tarball = make_tarball({"app/main.py": "x = 1"}, top_dir="owner-repo-sha")
        with patch(f"{_REPO}.tarball", return_value=tarball), \
             patch(
                 "app.codescan.scanners.SemgrepScanner.run",
                 side_effect=subprocess.TimeoutExpired(cmd="semgrep", timeout=300),
             ), \
             patch("app.codescan.scanners.GitleaksScanner.run", return_value=SAMPLE_GITLEAKS_JSON):
            records = scan_repo("owner/repo", "main", "token")
        assert len(records) == 1
        assert records[0]["tool"] == "gitleaks"


class TestRunCodescanBody:
    def test_one_repo_failure_does_not_stop_others(self, db_session):
        repos = [
            {"full_name": "owner/repo-fail", "default_branch": "main"},
            {"full_name": "owner/repo-ok", "default_branch": "main"},
        ]

        def _scan_side_effect(full_name, branch, token):
            if full_name == "owner/repo-fail":
                raise subprocess.TimeoutExpired(cmd="semgrep", timeout=300)
            return [{
                "repo_full_name": full_name, "file_path": "a.py", "line_start": 1,
                "line_end": 1, "rule_id": "rule.x", "message": "m", "severity": "ERROR",
                "cwe_ids": [], "owasp_categories": [], "code_snippet": "x",
                "cvss_score": 5.0, "cvss_vector": "v", "detected_at": _NOW,
            }]

        counters = CrawlCounters()
        with patch("app.codescan.crawler.list_target_repos", return_value=repos), \
             patch("app.codescan.crawler.scan_repo", side_effect=_scan_side_effect), \
             patch("app.codescan.crawler.CODESCAN_ISSUES.file_issues") as mock_issues:
            _run_codescan_body(db_session, counters)

        assert counters.inserted == 1
        ok_count = db_session.query(CodeFinding).filter_by(repo_full_name="owner/repo-ok").count()
        fail_count = db_session.query(CodeFinding).filter_by(
            repo_full_name="owner/repo-fail",
        ).count()
        assert ok_count == 1
        assert fail_count == 0
        mock_issues.assert_called_once()

    def test_excepted_findings_are_stored_but_not_filed_as_new_issues(self, db_session):
        """例外（受容など）のある検知は、再発しても、Issue 起票・通知の対象にしない（#403）。"""
        from datetime import timedelta

        from app.posture.finding_exceptions.models import FindingException

        db_session.add(FindingException(
            kind="code", repo_full_name="owner/repo", finding_key="a.py|rule.x",
            status="not_affected", reason="意図的", approver="owner",
            expires_at=_NOW + timedelta(days=5)))
        db_session.commit()
        records = [{
            "repo_full_name": "owner/repo", "file_path": "a.py", "line_start": 1,
            "line_end": 1, "rule_id": rule, "message": "m", "severity": "ERROR",
            "cwe_ids": [], "owasp_categories": [], "code_snippet": "x",
            "cvss_score": None, "cvss_vector": None, "detected_at": _NOW,
        } for rule in ("rule.x", "rule.y")]
        counters = CrawlCounters()

        repos = [{"full_name": "owner/repo", "default_branch": "main"}]
        with patch("app.codescan.crawler.list_target_repos", return_value=repos), \
             patch("app.codescan.crawler.scan_repo", return_value=records), \
             patch("app.codescan.crawler.CODESCAN_ISSUES.file_issues") as mock_issues:
            _run_codescan_body(db_session, counters)

        assert db_session.query(CodeFinding).count() == 2
        filed = mock_issues.call_args.args[0]
        assert [s["rule_id"] for s in filed] == ["rule.y"]

    def test_issue_filing_failure_does_not_raise(self, db_session):
        repos = [{"full_name": "owner/repo", "default_branch": "main"}]
        counters = CrawlCounters()
        with patch("app.codescan.crawler.list_target_repos", return_value=repos), \
             patch("app.codescan.crawler.scan_repo", return_value=[]), \
             patch("app.codescan.crawler.CODESCAN_ISSUES.file_issues",
                   side_effect=RuntimeError("boom")):
            _run_codescan_body(db_session, counters)  # 例外を送出しないことを確認

    def test_a_failed_tool_marks_the_repo_as_incomplete(self, db_session):
        """一部のツールが失敗した検査を、成功として記録しない。"""
        records = ScanRecords()
        records.failed_tools = frozenset({"semgrep"})
        counters = CrawlCounters()
        repos = [{"full_name": "owner/repo", "default_branch": "main"}]
        with patch("app.codescan.crawler.list_target_repos", return_value=repos), \
             patch("app.codescan.crawler.scan_repo", return_value=records), \
             patch("app.codescan.crawler.CODESCAN_ISSUES.file_issues"):
            _run_codescan_body(db_session, counters)

        assert counters.skipped == {"owner/repo"}


class TestFetchAndScanCode:
    def test_returns_counters_tuple(self, db_session):
        with patch("app.codescan.crawler._CodescanJob.run", return_value=(1, 2, 3)) as mock_run:
            result = fetch_and_scan_code(force=True)
        assert result == (1, 2, 3)
        mock_run.assert_called_once_with(force=True)

    def test_job_notifies_digest_instead_of_counts(self):
        from app.codescan.crawler import _CodescanJob
        job = _CodescanJob()
        job.new_snapshots.append({"repo_full_name": "u/r", "severity": "ERROR"})
        with (
            patch("app.codescan.crawler.notify_code_findings") as mock_notify,
            patch("app.core.runner.crawler_runner.notify_success") as mock_counts,
        ):
            job.after_success(CrawlCounters())
        mock_notify.assert_called_once_with(job.new_snapshots)
        mock_counts.assert_not_called()
