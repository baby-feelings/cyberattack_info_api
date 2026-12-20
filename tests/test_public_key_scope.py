"""公開キー（PUBLIC_API_KEY）の範囲のテスト（Issue #737）。

PUBLIC_API_KEY はダッシュボードの JS バンドルに埋め込まれ、誰でも取り出せる。
そのため、公開キーでは、プライベートリポジトリ名・PR タイトル・資産の重要度・内部のエラー文が
見えてはいけない。管理者キー・ログイン（セッション）では、従来どおり見える
（ログインでは、本人所有のリポジトリだけ）。
"""
from datetime import UTC, datetime

import pytest

from app.auth.session import create_session_token
from app.core.config import settings
from app.crawler_logs.models import CrawlerLog
from app.depscan.models import RepoAssetContext
from app.depsops.models import DependabotPrLog
from tests.conftest import TEST_API_KEY

PUBLIC_KEY = "public-key-for-dashboard"
PUBLIC = {"X-API-KEY": PUBLIC_KEY}
ADMIN = {"X-API-KEY": TEST_API_KEY}
# 公開キーでは見せない、リポジトリ情報を返す API
PRIVATE_PATHS = ["/api/depsops", "/api/depsops/stats", "/api/depscan/assets"]


@pytest.fixture(autouse=True)
def _public_key(monkeypatch):
    """公開キーを有効にする。"""
    monkeypatch.setattr(settings, "PUBLIC_API_KEY", PUBLIC_KEY)


def _session(username: str) -> dict:
    return {"Authorization": f"Bearer {create_session_token(username)}"}


def _seed(db_session):
    """本人（alice）と他人（bob）のリポジトリのデータを入れる。"""
    now = datetime(2026, 6, 1, tzinfo=UTC)
    db_session.add_all([
        DependabotPrLog(repo_full_name="alice/app", pr_number=1, title="bump a",
                        action="flagged", reason="メジャー", processed_at=now),
        DependabotPrLog(repo_full_name="bob/secret", pr_number=2, title="bump b",
                        action="flagged", reason="メジャー", processed_at=now),
        RepoAssetContext(repo_full_name="alice/app", is_production=True,
                         is_internet_facing=True, importance="high"),
        RepoAssetContext(repo_full_name="bob/secret", is_production=True,
                         is_internet_facing=False, importance="high"),
    ])
    db_session.commit()


@pytest.mark.parametrize("path", PRIVATE_PATHS)
class TestPrivateRepoInfoNeedsLogin:
    def test_public_key_is_rejected(self, client, db_session, path):
        _seed(db_session)
        assert client.get(path, headers=PUBLIC).status_code == 403

    def test_no_credentials_is_rejected(self, client, path):
        assert client.get(path).status_code == 403

    def test_admin_key_sees_everything(self, client, db_session, path):
        _seed(db_session)
        res = client.get(path, headers=ADMIN)
        assert res.status_code == 200
        assert "bob/secret" in res.text and "alice/app" in res.text

    def test_session_sees_only_own_repos(self, client, db_session, path):
        _seed(db_session)
        res = client.get(path, headers=_session("alice"))
        assert res.status_code == 200
        assert "alice/app" in res.text
        assert "bob/secret" not in res.text


class TestCrawlerLogsErrorMessage:
    def _log(self, db_session):
        t = datetime(2026, 6, 15, 19, 0, 0, tzinfo=UTC)
        db_session.add(CrawlerLog(
            crawler_type="KEV", status="error", started_at=t, finished_at=t,
            duration_seconds=1.0, inserted=0, updated=0, deleted=0,
            error_message="GitHub 404: baby-feelings/private-repo",
        ))
        db_session.commit()

    def test_public_key_does_not_see_error_message(self, client, db_session):
        self._log(db_session)
        res = client.get("/api/crawler-logs", headers=PUBLIC)
        assert res.status_code == 200
        assert "private-repo" not in res.text
        assert res.json()[0]["status"] == "error"  # 成否は見せる

    def test_admin_key_sees_error_message(self, client, db_session):
        self._log(db_session)
        res = client.get("/api/crawler-logs", headers=ADMIN)
        assert "private-repo" in res.json()[0]["error_message"]


class TestCrawlerLogsTypes:
    """公開キーには KEV / OSV の行だけを返す（Issue #739）。内部ジョブの情報は見せない。"""

    def _logs(self, db_session):
        t = datetime(2026, 6, 15, 19, 0, 0, tzinfo=UTC)
        for kind in ("KEV", "OSV", "DEPSCAN", "CODESCAN", "DEPSOPS"):
            db_session.add(CrawlerLog(
                crawler_type=kind, status="success", started_at=t, finished_at=t,
                duration_seconds=1.0, inserted=0, updated=0, deleted=0,
            ))
        db_session.commit()

    @staticmethod
    def _types(res):
        return {row["crawler_type"] for row in res.json()}

    def test_public_key_sees_only_kev_and_osv(self, client, db_session):
        self._logs(db_session)
        res = client.get("/api/crawler-logs", headers=PUBLIC)
        assert res.status_code == 200
        assert self._types(res) == {"KEV", "OSV"}

    def test_public_key_cannot_ask_for_internal_type(self, client, db_session):
        self._logs(db_session)
        res = client.get("/api/crawler-logs?crawler_type=DEPSCAN", headers=PUBLIC)
        assert res.status_code == 403

    def test_public_key_can_ask_for_kev(self, client, db_session):
        self._logs(db_session)
        res = client.get("/api/crawler-logs?crawler_type=kev", headers=PUBLIC)
        assert res.status_code == 200 and self._types(res) == {"KEV"}

    def test_admin_key_sees_every_type(self, client, db_session):
        self._logs(db_session)
        res = client.get("/api/crawler-logs", headers=ADMIN)
        assert self._types(res) == {"KEV", "OSV", "DEPSCAN", "CODESCAN", "DEPSOPS"}

    def test_session_sees_every_type_but_not_error_message(self, client, db_session):
        self._logs(db_session)
        res = client.get("/api/crawler-logs", headers=_session("alice"))
        assert res.status_code == 200
        assert self._types(res) == {"KEV", "OSV", "DEPSCAN", "CODESCAN", "DEPSOPS"}
        assert all(row["error_message"] is None for row in res.json())

    def test_invalid_credentials_are_rejected(self, client):
        assert client.get("/api/crawler-logs", headers={"X-API-KEY": "wrong"}).status_code == 403
        assert client.get("/api/crawler-logs").status_code == 403
