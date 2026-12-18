"""GET /api/depscan（一覧・例外・未解決の総数・優先度の理由・purl）のテスト。

依存ライブラリ脆弱性スキャン（DEPSCAN）の API テスト。共通の部品は `tests.depscan.support`。
"""
import os
from datetime import UTC, datetime
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")


from app.auth.session import create_session_token  # noqa: E402
from app.depscan.models import RepoAssetContext  # noqa: E402
from app.kev.models import Vulnerability  # noqa: E402
from tests.depscan.support import make_finding  # noqa: E402

TEST_API_KEY = "test-api-key-for-pytest"
HEADERS = {"X-API-KEY": TEST_API_KEY}

_NOW = datetime.now(UTC)


# ──────────────────────────────────────────────────────────────
# GET /api/depscan
# ──────────────────────────────────────────────────────────────


class TestListDepscan:
    def test_empty(self, client):
        res = client.get("/api/depscan", headers=HEADERS)
        assert res.status_code == 200
        assert res.json()["total"] == 0

    def test_requires_auth(self, client):
        res = client.get("/api/depscan")
        assert res.status_code == 403

    def test_returns_record(self, client, db_session):
        make_finding(db_session)
        res = client.get("/api/depscan", headers=HEADERS)
        body = res.json()
        assert body["total"] == 1
        assert body["data"][0]["package_name"] == "cryptography"
        assert body["data"][0]["resolved_at"] is None

    def test_filter_by_repo(self, client, db_session):
        make_finding(db_session, repo_full_name="baby-feelings/repo-a", osv_id="GHSA-a")
        make_finding(db_session, repo_full_name="baby-feelings/repo-b", osv_id="GHSA-b")
        res = client.get("/api/depscan?repo=baby-feelings/repo-a", headers=HEADERS)
        body = res.json()
        assert body["total"] == 1
        assert body["data"][0]["repo_full_name"] == "baby-feelings/repo-a"

    def test_filter_by_owner(self, client, db_session):
        make_finding(db_session, repo_full_name="baby-feelings/repo-a", osv_id="GHSA-a")
        make_finding(db_session, repo_full_name="other-owner/repo-b", osv_id="GHSA-b")
        res = client.get("/api/depscan?owner=baby-feelings", headers=HEADERS)
        body = res.json()
        assert body["total"] == 1
        assert body["data"][0]["repo_full_name"] == "baby-feelings/repo-a"

    def test_filter_by_owner_does_not_match_substring(self, client, db_session):
        """`owner` はリポジトリオーナー単位の一致（前方一致 + '/'）で、部分文字列一致ではない。"""
        make_finding(db_session, repo_full_name="baby-feelings-fork/repo-a", osv_id="GHSA-a")
        res = client.get("/api/depscan?owner=baby-feelings", headers=HEADERS)
        assert res.json()["total"] == 0

    def test_filter_by_ecosystem(self, client, db_session):
        make_finding(db_session, ecosystem="PyPI", osv_id="GHSA-py")
        make_finding(db_session, ecosystem="npm", package_name="axios", osv_id="GHSA-npm")
        res = client.get("/api/depscan?ecosystem=npm", headers=HEADERS)
        body = res.json()
        assert body["total"] == 1
        assert body["data"][0]["ecosystem"] == "npm"

    def test_filter_by_severity_case_insensitive(self, client, db_session):
        make_finding(db_session, severity="CRITICAL", osv_id="GHSA-crit")
        res = client.get("/api/depscan?severity=critical", headers=HEADERS)
        assert res.json()["total"] == 1

    def test_filter_by_resolved(self, client, db_session):
        make_finding(db_session, osv_id="GHSA-open")
        make_finding(db_session, osv_id="GHSA-resolved", resolved_at=_NOW)
        res_open = client.get("/api/depscan?resolved=false", headers=HEADERS)
        res_resolved = client.get("/api/depscan?resolved=true", headers=HEADERS)
        assert res_open.json()["total"] == 1
        assert res_resolved.json()["total"] == 1
        assert res_resolved.json()["data"][0]["osv_id"] == "GHSA-resolved"

    def test_pagination(self, client, db_session):
        for i in range(3):
            make_finding(db_session, osv_id=f"GHSA-{i}")
        res = client.get("/api/depscan?per_page=2&page=1", headers=HEADERS)
        assert len(res.json()["data"]) == 2

    def test_session_token_forces_owner_scope(self, client, db_session):
        """セッショントークン認証時、owner指定に関わらずログインユーザー本人のみに絞り込まれる。"""
        make_finding(db_session, repo_full_name="octocat/repo-a", osv_id="GHSA-mine")
        make_finding(db_session, repo_full_name="baby-feelings/baby_grow", osv_id="GHSA-others")
        with patch("app.auth.session.settings.SESSION_SECRET_KEY", "test-secret"):
            token = create_session_token("octocat")
            res = client.get(
                "/api/depscan?owner=baby-feelings",
                headers={"Authorization": f"Bearer {token}"},
            )
        body = res.json()
        assert body["total"] == 1
        assert body["data"][0]["repo_full_name"] == "octocat/repo-a"

    def test_session_token_rejects_mismatched_repo_param(self, client, db_session):
        with patch("app.auth.session.settings.SESSION_SECRET_KEY", "test-secret"):
            token = create_session_token("octocat")
            res = client.get(
                "/api/depscan?repo=baby-feelings/baby_grow",
                headers={"Authorization": f"Bearer {token}"},
            )
        assert res.status_code == 403

    def test_invalid_session_token_and_no_api_key_returns_403(self, client):
        res = client.get(
            "/api/depscan", headers={"Authorization": "Bearer not-a-real-token"},
        )
        assert res.status_code == 403

    def test_returns_repo_visibility(self, client, db_session):
        """Issue #131: repo_visibilityフィールドがそのまま返ること。"""
        make_finding(db_session, repo_visibility="private")
        res = client.get("/api/depscan", headers=HEADERS)
        assert res.json()["data"][0]["repo_visibility"] == "private"

    def test_asset_context_null_when_not_configured(self, client, db_session):
        """Issue #131: 資産コンテキスト未設定のリポジトリはnullを返すこと。"""
        make_finding(db_session)
        res = client.get("/api/depscan", headers=HEADERS)
        assert res.json()["data"][0]["asset_context"] is None

    def test_asset_context_attached_when_configured(self, client, db_session):
        """Issue #131: 設定済みの資産コンテキストが検知結果に埋め込まれること。"""
        from app.depscan.models import RepoAssetContext

        make_finding(db_session, repo_full_name="baby-feelings/prod-app", osv_id="GHSA-ctx")
        db_session.add(RepoAssetContext(
            repo_full_name="baby-feelings/prod-app",
            is_production=True,
            is_internet_facing=True,
            importance="high",
        ))
        db_session.commit()

        res = client.get("/api/depscan", headers=HEADERS)
        ctx = res.json()["data"][0]["asset_context"]
        assert ctx["is_production"] is True
        assert ctx["is_internet_facing"] is True
        assert ctx["importance"] == "high"


class TestListDepscanExcepted:
    """include_excepted=false で、例外にした検知を一覧から除く（ダッシュボードの初期表示）。"""

    def _setup(self, db_session):
        from datetime import timedelta

        from app.posture.finding_exceptions.models import FindingException

        repo = "baby-feelings/repo-a"
        make_finding(db_session, repo_full_name=repo, osv_id="GHSA-a")
        make_finding(db_session, repo_full_name=repo, osv_id="GHSA-b")
        db_session.add(FindingException(
            kind="dependency", repo_full_name=repo,
            finding_key="PyPI|cryptography|GHSA-b", status="not_affected",
            reason="意図的", approver="owner", expires_at=_NOW + timedelta(days=5),
        ))
        db_session.commit()

    def test_default_includes_excepted(self, client, db_session):
        self._setup(db_session)
        assert client.get("/api/depscan", headers=HEADERS).json()["total"] == 2

    def test_exclude_excepted_returns_only_actionable(self, client, db_session):
        self._setup(db_session)
        body = client.get("/api/depscan?include_excepted=false", headers=HEADERS).json()
        assert body["total"] == 1
        assert body["data"][0]["osv_id"] == "GHSA-a"


class TestListDepscanOpenTotal:
    """open_total は、未解決かつ例外でない件数（total は、解決済み・例外を含む）。"""

    def _setup(self, db_session):
        from datetime import timedelta

        from app.posture.finding_exceptions.models import FindingException

        repo = "baby-feelings/repo-a"
        make_finding(db_session, repo_full_name=repo, osv_id="GHSA-open")
        make_finding(db_session, repo_full_name=repo, osv_id="GHSA-excepted")
        make_finding(db_session, repo_full_name=repo, osv_id="GHSA-resolved", resolved_at=_NOW)
        make_finding(db_session, repo_full_name="baby-feelings/repo-b", osv_id="GHSA-other")
        db_session.add(FindingException(
            kind="dependency", repo_full_name=repo,
            finding_key="PyPI|cryptography|GHSA-excepted", status="not_affected",
            reason="意図的", approver="owner", expires_at=_NOW + timedelta(days=5),
        ))
        db_session.commit()

    def test_counts_only_actionable_findings(self, client, db_session):
        self._setup(db_session)
        body = client.get("/api/depscan", headers=HEADERS).json()
        assert body["total"] == 4  # 解決済み・例外を含む全件
        assert body["open_total"] == 2  # GHSA-open と repo-b の GHSA-other

    def test_follows_the_repo_filter(self, client, db_session):
        self._setup(db_session)
        body = client.get("/api/depscan?repo=baby-feelings/repo-a", headers=HEADERS).json()
        assert body["total"] == 3
        assert body["open_total"] == 1

    def test_is_not_affected_by_resolved_or_include_excepted(self, client, db_session):
        self._setup(db_session)
        a = client.get("/api/depscan?resolved=true", headers=HEADERS).json()
        b = client.get("/api/depscan?include_excepted=false", headers=HEADERS).json()
        assert a["total"] == 1 and a["open_total"] == 2
        assert b["total"] == 3 and b["open_total"] == 2  # 例外のみ除く（解決済みは含む）

    def test_matches_the_stats_count(self, client, db_session):
        self._setup(db_session)
        stats = client.get("/api/depscan/stats", headers=HEADERS).json()
        assert client.get("/api/depscan", headers=HEADERS).json()["open_total"] == stats["total"]


class TestListDepscanPriorityReasons:
    """GET /api/depscan の priority_reasons フィールド（統合テスト）。"""

    def test_empty_list_when_no_signals(self, client, db_session):
        make_finding(db_session)
        res = client.get("/api/depscan", headers=HEADERS)
        assert res.json()["data"][0]["priority_reasons"] == []

    def test_includes_kev_listed_for_matching_cve(self, client, db_session):
        db_session.add(Vulnerability(
            cve_id="CVE-2024-0001", vendor_project="V", product="P",
            vulnerability_name="n", description="d", required_action=None,
            date_added=_NOW.date(), epss_score=0.8,
        ))
        db_session.commit()
        make_finding(db_session, cve_ids=["CVE-2024-0001"])

        res = client.get("/api/depscan", headers=HEADERS)
        reasons = res.json()["data"][0]["priority_reasons"]
        assert "kev_listed" in reasons
        assert "epss_high" in reasons

    def test_includes_asset_context_reasons(self, client, db_session):
        make_finding(db_session, repo_full_name="baby-feelings/prod-app")
        db_session.add(RepoAssetContext(
            repo_full_name="baby-feelings/prod-app",
            is_production=True, is_internet_facing=True, importance="high",
        ))
        db_session.commit()

        res = client.get("/api/depscan", headers=HEADERS)
        reasons = res.json()["data"][0]["priority_reasons"]
        assert set(reasons) == {
            "internet_facing_asset", "production_asset", "high_importance_asset",
        }


class TestListDepscanPurl:
    """GET /api/depscan の purl フィールド（Issue #133、統合テスト）。"""

    def test_includes_purl(self, client, db_session):
        make_finding(db_session, ecosystem="PyPI", package_name="cryptography",
                       installed_version="3.4.7")
        res = client.get("/api/depscan", headers=HEADERS)
        assert res.json()["data"][0]["purl"] == "pkg:pypi/cryptography@3.4.7"


# ──────────────────────────────────────────────────────────────
# GET /api/depscan/export（SBOMエクスポート、Issue #133）
# ──────────────────────────────────────────────────────────────
