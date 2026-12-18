"""SBOM のエクスポート API（/api/depscan/sbom）のテスト。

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


class TestExportDepscanSbom:
    def test_requires_auth(self, client):
        res = client.get("/api/depscan/export?repo=baby-feelings/baby_grow")
        assert res.status_code == 403

    def test_requires_repo_param(self, client):
        res = client.get("/api/depscan/export", headers=HEADERS)
        assert res.status_code == 422

    def test_cyclonedx_export(self, client, db_session):
        make_finding(db_session)
        res = client.get(
            "/api/depscan/export?repo=baby-feelings/baby_grow&format=cyclonedx",
            headers=HEADERS,
        )
        assert res.status_code == 200
        assert res.headers["content-type"] == "application/vnd.cyclonedx+json"
        body = res.json()
        assert body["bomFormat"] == "CycloneDX"
        assert len(body["components"]) == 1

    def test_spdx_export(self, client, db_session):
        make_finding(db_session)
        res = client.get(
            "/api/depscan/export?repo=baby-feelings/baby_grow&format=spdx",
            headers=HEADERS,
        )
        assert res.status_code == 200
        assert res.headers["content-type"] == "application/spdx+json"
        body = res.json()
        assert body["spdxVersion"] == "SPDX-2.3"
        assert len(body["packages"]) == 1

    def test_defaults_to_cyclonedx_when_format_omitted(self, client, db_session):
        make_finding(db_session)
        res = client.get(
            "/api/depscan/export?repo=baby-feelings/baby_grow", headers=HEADERS,
        )
        assert res.json()["bomFormat"] == "CycloneDX"

    def test_rejects_unknown_format(self, client):
        res = client.get(
            "/api/depscan/export?repo=baby-feelings/baby_grow&format=xml", headers=HEADERS,
        )
        assert res.status_code == 422

    def test_only_includes_matching_repo(self, client, db_session):
        make_finding(db_session, repo_full_name="baby-feelings/repo-a", osv_id="GHSA-a")
        make_finding(db_session, repo_full_name="baby-feelings/repo-b", osv_id="GHSA-b")
        res = client.get(
            "/api/depscan/export?repo=baby-feelings/repo-a", headers=HEADERS,
        )
        body = res.json()
        assert len(body["vulnerabilities"]) == 1
        assert body["vulnerabilities"][0]["id"] == "GHSA-a"

    def test_filters_by_resolved(self, client, db_session):
        make_finding(db_session, osv_id="GHSA-open", resolved_at=None)
        make_finding(db_session, osv_id="GHSA-resolved", resolved_at=_NOW)
        res = client.get(
            "/api/depscan/export?repo=baby-feelings/baby_grow&resolved=false",
            headers=HEADERS,
        )
        body = res.json()
        assert len(body["vulnerabilities"]) == 1
        assert body["vulnerabilities"][0]["id"] == "GHSA-open"

    def test_filters_by_resolved_true(self, client, db_session):
        make_finding(db_session, osv_id="GHSA-open", resolved_at=None)
        make_finding(db_session, osv_id="GHSA-resolved", resolved_at=_NOW)
        res = client.get(
            "/api/depscan/export?repo=baby-feelings/baby_grow&resolved=true",
            headers=HEADERS,
        )
        body = res.json()
        assert len(body["vulnerabilities"]) == 1
        assert body["vulnerabilities"][0]["id"] == "GHSA-resolved"

    def test_empty_repo_produces_empty_sbom(self, client):
        res = client.get(
            "/api/depscan/export?repo=baby-feelings/no-findings", headers=HEADERS,
        )
        assert res.status_code == 200
        assert res.json()["components"] == []

    def test_session_token_forces_owner_scope(self, client, db_session):
        make_finding(db_session, repo_full_name="octocat/repo-a", osv_id="GHSA-mine")
        with patch("app.auth.session.settings.SESSION_SECRET_KEY", "test-secret"):
            token = create_session_token("octocat")
            res = client.get(
                "/api/depscan/export?repo=octocat/repo-a",
                headers={"Authorization": f"Bearer {token}"},
            )
        assert res.status_code == 200

    def test_session_token_rejects_other_owners_repo(self, client, db_session):
        make_finding(db_session, repo_full_name="baby-feelings/baby_grow")
        with patch("app.auth.session.settings.SESSION_SECRET_KEY", "test-secret"):
            token = create_session_token("octocat")
            res = client.get(
                "/api/depscan/export?repo=baby-feelings/baby_grow",
                headers={"Authorization": f"Bearer {token}"},
            )
        assert res.status_code == 403


class TestExportDepscanSbomInventory:
    """content=inventory（依存の全量）のエクスポート。"""

    def _add_inventory(self, db_session, repo="baby-feelings/baby_grow"):
        from app.depscan.models import RepoDependency

        db_session.add_all([
            RepoDependency(
                repo_full_name=repo, ecosystem="PyPI", package_name="cryptography",
                version="3.4.7", manifest_path="requirements.txt",
            ),
            RepoDependency(
                repo_full_name=repo, ecosystem="PyPI", package_name="httpx",
                version="0.28.1", manifest_path="requirements.txt",
            ),
        ])
        db_session.commit()

    def test_inventory_includes_dependencies_without_findings(self, client, db_session):
        make_finding(db_session)
        self._add_inventory(db_session)
        res = client.get(
            "/api/depscan/export?repo=baby-feelings/baby_grow&content=inventory",
            headers=HEADERS,
        )
        assert res.status_code == 200
        body = res.json()
        assert len(body["components"]) == 2
        assert len(body["vulnerabilities"]) == 1

    def test_inventory_spdx(self, client, db_session):
        self._add_inventory(db_session)
        res = client.get(
            "/api/depscan/export?repo=baby-feelings/baby_grow&format=spdx&content=inventory",
            headers=HEADERS,
        )
        assert res.status_code == 200
        assert len(res.json()["packages"]) == 2

    def test_default_content_is_findings_only(self, client, db_session):
        make_finding(db_session)
        self._add_inventory(db_session)
        res = client.get("/api/depscan/export?repo=baby-feelings/baby_grow", headers=HEADERS)
        assert len(res.json()["components"]) == 1

    def test_inventory_of_other_repo_is_not_mixed_in(self, client, db_session):
        self._add_inventory(db_session, repo="baby-feelings/other")
        res = client.get(
            "/api/depscan/export?repo=baby-feelings/baby_grow&content=inventory",
            headers=HEADERS,
        )
        assert res.json()["components"] == []

    def test_invalid_content_is_rejected(self, client):
        res = client.get(
            "/api/depscan/export?repo=baby-feelings/baby_grow&content=all", headers=HEADERS,
        )
        assert res.status_code == 422

    def test_session_token_rejects_other_owners_inventory(self, client, db_session):
        """全量モードでも、他人のリポジトリは取得できないこと。"""
        self._add_inventory(db_session)
        with patch("app.auth.session.settings.SESSION_SECRET_KEY", "test-secret"):
            token = create_session_token("octocat")
            res = client.get(
                "/api/depscan/export?repo=baby-feelings/baby_grow&content=inventory",
                headers={"Authorization": f"Bearer {token}"},
            )
        assert res.status_code == 403


# ──────────────────────────────────────────────────────────────
# app.depscan.scan.crawler
# ──────────────────────────────────────────────────────────────


# app.depscan.issues.issue_management のテスト（_file_github_issues・
# _close_resolved_repo_issues）は tests/depscan/test_issue_management.py に移動済み。


# ──────────────────────────────────────────────────────────────
# app.depscan.scan.user_scan.run_depscan_for_user / get_user_scan_status
# ──────────────────────────────────────────────────────────────
