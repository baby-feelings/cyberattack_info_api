"""資産コンテキスト（/api/depscan/asset-contexts）の一覧・設定のテスト。

依存ライブラリ脆弱性スキャン（DEPSCAN）の API テスト。共通の部品は `tests.depscan.support`。
"""
import os

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")


TEST_API_KEY = "test-api-key-for-pytest"
HEADERS = {"X-API-KEY": TEST_API_KEY}


# ──────────────────────────────────────────────────────────────
# GET /api/depscan
# ──────────────────────────────────────────────────────────────


class TestListAssetContexts:
    def test_requires_auth(self, client):
        res = client.get("/api/depscan/assets")
        assert res.status_code == 403

    def test_empty(self, client):
        res = client.get("/api/depscan/assets", headers=HEADERS)
        assert res.status_code == 200
        assert res.json()["data"] == []

    def test_returns_configured_contexts(self, client, db_session):
        from app.depscan.models import RepoAssetContext

        db_session.add(RepoAssetContext(
            repo_full_name="baby-feelings/prod-app",
            is_production=True,
            is_internet_facing=True,
            importance="high",
        ))
        db_session.commit()

        res = client.get("/api/depscan/assets", headers=HEADERS)
        data = res.json()["data"]
        assert len(data) == 1
        assert data[0]["repo_full_name"] == "baby-feelings/prod-app"
        assert data[0]["is_production"] is True
        assert data[0]["importance"] == "high"


class TestSetAssetContext:
    def test_requires_auth(self, client):
        res = client.put(
            "/admin/depscan/assets/baby-feelings/prod-app",
            json={"is_production": True, "is_internet_facing": True, "importance": "high"},
        )
        assert res.status_code == 403

    def test_creates_new_context(self, client, db_session):
        res = client.put(
            "/admin/depscan/assets/baby-feelings/prod-app",
            headers=HEADERS,
            json={"is_production": True, "is_internet_facing": False, "importance": "medium"},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["repo_full_name"] == "baby-feelings/prod-app"
        assert body["is_production"] is True
        assert body["is_internet_facing"] is False
        assert body["importance"] == "medium"

        from app.depscan.models import RepoAssetContext
        row = db_session.query(RepoAssetContext).filter_by(
            repo_full_name="baby-feelings/prod-app",
        ).first()
        assert row is not None
        assert row.importance == "medium"

    def test_upserts_existing_context(self, client, db_session):
        from app.depscan.models import RepoAssetContext

        db_session.add(RepoAssetContext(
            repo_full_name="baby-feelings/prod-app",
            is_production=False,
            is_internet_facing=False,
            importance=None,
        ))
        db_session.commit()

        res = client.put(
            "/admin/depscan/assets/baby-feelings/prod-app",
            headers=HEADERS,
            json={"is_production": True, "is_internet_facing": True, "importance": "high"},
        )
        assert res.status_code == 200

        rows = db_session.query(RepoAssetContext).filter_by(
            repo_full_name="baby-feelings/prod-app",
        ).all()
        assert len(rows) == 1  # 新規行が増えず上書きされること
        assert rows[0].is_production is True
        assert rows[0].importance == "high"

    def test_rejects_invalid_importance(self, client):
        res = client.put(
            "/admin/depscan/assets/baby-feelings/prod-app",
            headers=HEADERS,
            json={"is_production": True, "is_internet_facing": True, "importance": "critical"},
        )
        assert res.status_code == 422

    def test_defaults_when_fields_omitted(self, client):
        res = client.put(
            "/admin/depscan/assets/baby-feelings/prod-app", headers=HEADERS, json={},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["is_production"] is False
        assert body["is_internet_facing"] is False
        assert body["importance"] is None


# ──────────────────────────────────────────────────────────────
# app.depscan.api.router: 優先度理由（priority_reasons、Issue #135）
# ──────────────────────────────────────────────────────────────


# app.depscan.api.priority のユニットテスト（_fetch_kev_map・_compute_priority_reasons）は
# tests/depscan/test_priority.py に移動済み。GET /api/depscan 経由の統合テストのみ以下に残す。
