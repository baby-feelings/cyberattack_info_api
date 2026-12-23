"""GET /api/depscan/stats と POST /admin/depscan-crawl のテスト。

依存ライブラリ脆弱性スキャン（DEPSCAN）の API テスト。共通の部品は `tests.depscan.support`。
"""
import os
from datetime import UTC, datetime
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")


from app.auth.session import create_session_token  # noqa: E402
from tests.depscan.support import make_finding  # noqa: E402

TEST_API_KEY = "test-api-key-for-pytest"
HEADERS = {"X-API-KEY": TEST_API_KEY}

_NOW = datetime.now(UTC)


# ──────────────────────────────────────────────────────────────
# GET /api/depscan
# ──────────────────────────────────────────────────────────────


class TestDepscanStats:
    def test_empty(self, client):
        res = client.get("/api/depscan/stats", headers=HEADERS)
        assert res.status_code == 200
        assert res.json()["total"] == 0

    def test_requires_auth(self, client):
        res = client.get("/api/depscan/stats")
        assert res.status_code == 403

    def test_counts_unresolved_only(self, client, db_session):
        make_finding(db_session, repo_full_name="baby-feelings/repo-a", osv_id="GHSA-open")
        make_finding(
            db_session, repo_full_name="baby-feelings/repo-a",
            osv_id="GHSA-resolved", resolved_at=_NOW,
        )
        res = client.get("/api/depscan/stats", headers=HEADERS)
        body = res.json()
        assert body["total"] == 1
        assert body["repos"] == [{"repo_full_name": "baby-feelings/repo-a", "count": 1}]

    def test_session_token_forces_owner_scope(self, client, db_session):
        make_finding(db_session, repo_full_name="octocat/repo-a", osv_id="GHSA-mine")
        make_finding(db_session, repo_full_name="baby-feelings/app-two", osv_id="GHSA-others")
        with patch("app.auth.session.settings.SESSION_SECRET_KEY", "test-secret"):
            token = create_session_token("octocat")
            res = client.get(
                "/api/depscan/stats", headers={"Authorization": f"Bearer {token}"},
            )
        body = res.json()
        assert body["total"] == 1
        assert body["repos"] == [{"repo_full_name": "octocat/repo-a", "count": 1}]


# ──────────────────────────────────────────────────────────────
# POST /admin/depscan-crawl
# ──────────────────────────────────────────────────────────────


class TestAdminDepscanCrawl:
    def test_trigger_depscan_crawl(self, client):
        with patch("app.depscan.api.router.fetch_and_scan_dependencies", return_value=(0, 0, 0)):
            res = client.post("/admin/depscan-crawl", headers=HEADERS)
        assert res.status_code == 202
        assert "background" in res.json()["message"].lower()

    def test_requires_auth(self, client):
        res = client.post("/admin/depscan-crawl")
        assert res.status_code == 403

    def test_force_query_param_is_passed_through(self, client):
        """?force=true が fetch_and_scan_dependencies(force=True) に渡ること（Issue #239）。"""
        with patch(
            "app.auth.admin_trigger.run_in_background", side_effect=lambda name, fn: fn(),
        ), patch(
            "app.depscan.api.router.fetch_and_scan_dependencies", return_value=(0, 0, 0),
        ) as mock_fetch:
            res = client.post("/admin/depscan-crawl?force=true", headers=HEADERS)
        assert res.status_code == 202
        mock_fetch.assert_called_once_with(force=True)


# ──────────────────────────────────────────────────────────────
# GET /api/depscan/assets, PUT /admin/depscan/assets/{owner}/{repo}
# （Issue #131: リポジトリ資産コンテキスト）
# ──────────────────────────────────────────────────────────────


class TestDepscanStatsExploited:
    """悪用確認済み（KEV 掲載の CVE を持つ未解決の検知）の件数（#726）。"""

    def _kev(self, db_session, cve_id: str) -> None:
        from app.kev.models import Vulnerability

        db_session.add(Vulnerability(
            cve_id=cve_id, vendor_project="V", product="P", vulnerability_name="n",
            description="d", required_action=None, date_added=_NOW.date(),
        ))
        db_session.commit()

    def test_counts_unresolved_kev_listed_findings(self, client, db_session):
        self._kev(db_session, "CVE-2024-0001")
        make_finding(db_session, osv_id="GHSA-a", cve_ids=["CVE-2024-0001"])
        make_finding(db_session, osv_id="GHSA-b", cve_ids=["CVE-2024-9999"])
        make_finding(db_session, osv_id="GHSA-c", cve_ids=[])
        body = client.get("/api/depscan/stats", headers=HEADERS).json()
        assert body["exploited_count"] == 1

    def test_excludes_resolved_findings(self, client, db_session):
        self._kev(db_session, "CVE-2024-0001")
        make_finding(db_session, osv_id="GHSA-a", cve_ids=["CVE-2024-0001"], resolved_at=_NOW)
        assert client.get("/api/depscan/stats", headers=HEADERS).json()["exploited_count"] == 0

    def test_zero_when_no_findings(self, client):
        assert client.get("/api/depscan/stats", headers=HEADERS).json()["exploited_count"] == 0
