"""クローラー実行ログ API のテスト。

GET /api/crawler-logs エンドポイントおよび write_crawler_log ヘルパーを検証する。
"""
from datetime import UTC, datetime
from unittest.mock import patch

from app.core.types import CrawlerType
from app.crawler_logs.models import CrawlerLog
from app.crawler_logs.writer import (
    add_crawl_logged_listener,
    remove_crawl_logged_listener,
    write_crawler_log,
)
from tests.conftest import TEST_API_KEY

HEADERS = {"X-API-KEY": TEST_API_KEY}

# テスト用の固定日時
_T0 = datetime(2026, 6, 15, 19, 0, 0, tzinfo=UTC)
_T1 = datetime(2026, 6, 15, 19, 1, 30, tzinfo=UTC)  # 90 秒後


def _make_log(db_session, **kwargs) -> CrawlerLog:
    """テスト用 CrawlerLog レコードを挿入するヘルパー。"""
    defaults = {
        "crawler_type": "KEV",
        "status": "success",
        "started_at": _T0,
        "finished_at": _T1,
        "duration_seconds": 90.0,
        "inserted": 5,
        "updated": 2,
        "deleted": 0,
        "error_message": None,
    }
    defaults.update(kwargs)
    record = CrawlerLog(**defaults)
    db_session.add(record)
    db_session.commit()
    return record


# ──────────────────────────────────────────────────────────────
# GET /api/crawler-logs
# ──────────────────────────────────────────────────────────────


class TestListCrawlerLogs:
    def test_empty(self, client):
        """ログがない場合は空リストを返す。"""
        res = client.get("/api/crawler-logs", headers=HEADERS)
        assert res.status_code == 200
        assert res.json() == []

    def test_requires_auth(self, client):
        """API キーなしは 403。"""
        res = client.get("/api/crawler-logs")
        assert res.status_code == 403

    def test_returns_log_fields(self, client, db_session):
        """全フィールドが正しく返ること。"""
        _make_log(db_session, inserted=10, updated=3)
        res = client.get("/api/crawler-logs", headers=HEADERS)
        assert res.status_code == 200
        body = res.json()
        assert len(body) == 1
        log = body[0]
        assert log["crawler_type"] == "KEV"
        assert log["status"] == "success"
        assert log["inserted"] == 10
        assert log["updated"] == 3
        assert log["deleted"] == 0
        assert log["duration_seconds"] == 90.0
        assert log["error_message"] is None
        # ISO 8601 形式であること
        assert "2026-06-15" in log["started_at"]

    def test_sorted_by_started_at_desc(self, client, db_session):
        """新しい順に返ること。"""
        early = datetime(2026, 6, 14, 19, 0, 0, tzinfo=UTC)
        late  = datetime(2026, 6, 15, 19, 0, 0, tzinfo=UTC)
        _make_log(db_session, started_at=early, finished_at=early)
        _make_log(db_session, started_at=late,  finished_at=late)
        res = client.get("/api/crawler-logs", headers=HEADERS)
        body = res.json()
        assert body[0]["started_at"] > body[1]["started_at"]

    def test_filter_by_crawler_type_kev(self, client, db_session):
        """crawler_type=KEV で KEV ログのみ返ること。"""
        _make_log(db_session, crawler_type="KEV")
        _make_log(db_session, crawler_type="OSV")
        res = client.get("/api/crawler-logs?crawler_type=KEV", headers=HEADERS)
        body = res.json()
        assert len(body) == 1
        assert body[0]["crawler_type"] == "KEV"

    def test_filter_by_crawler_type_osv(self, client, db_session):
        """crawler_type=OSV で OSV ログのみ返ること。"""
        _make_log(db_session, crawler_type="KEV")
        _make_log(db_session, crawler_type="OSV", deleted=10)
        res = client.get("/api/crawler-logs?crawler_type=OSV", headers=HEADERS)
        body = res.json()
        assert len(body) == 1
        assert body[0]["crawler_type"] == "OSV"
        assert body[0]["deleted"] == 10

    def test_filter_by_crawler_type_case_insensitive(self, client, db_session):
        """crawler_type フィルタは大文字に正規化されること。"""
        _make_log(db_session, crawler_type="KEV")
        res = client.get("/api/crawler-logs?crawler_type=kev", headers=HEADERS)
        assert len(res.json()) == 1

    def test_filter_by_status_success(self, client, db_session):
        """status=success でフィルタできること。"""
        _make_log(db_session, status="success")
        _make_log(db_session, status="error", error_message="timeout")
        res = client.get("/api/crawler-logs?status=success", headers=HEADERS)
        body = res.json()
        assert len(body) == 1
        assert body[0]["status"] == "success"

    def test_filter_by_status_error(self, client, db_session):
        """status=error でエラーログのみ返り、error_message が含まれること。"""
        _make_log(db_session, status="success")
        _make_log(db_session, status="error", error_message="Connection refused")
        res = client.get("/api/crawler-logs?status=error", headers=HEADERS)
        body = res.json()
        assert len(body) == 1
        assert body[0]["status"] == "error"
        assert body[0]["error_message"] == "Connection refused"

    def test_limit_parameter(self, client, db_session):
        """limit パラメータが機能すること。"""
        for i in range(5):
            t = datetime(2026, 6, i + 10, 0, 0, 0, tzinfo=UTC)
            _make_log(db_session, started_at=t, finished_at=t)
        res = client.get("/api/crawler-logs?limit=3", headers=HEADERS)
        assert len(res.json()) == 3

    def test_error_log_has_message(self, client, db_session):
        """エラーログに error_message が記録されていること。"""
        _make_log(
            db_session,
            status="error",
            inserted=0,
            updated=0,
            error_message="HTTP 503 Service Unavailable",
        )
        res = client.get("/api/crawler-logs", headers=HEADERS)
        log = res.json()[0]
        assert log["status"] == "error"
        assert "503" in log["error_message"]


# ──────────────────────────────────────────────────────────────
# write_crawler_log ヘルパー
# ──────────────────────────────────────────────────────────────


class TestWriteCrawlerLog:
    def test_writes_success_log(self, db_session):
        """成功ログが DB に書き込まれること。"""
        # write_crawler_log は内部で SessionLocal を使うため、テスト DB を注入
        from tests.conftest import TestSessionLocal
        with patch("app.crawler_logs.writer.SessionLocal", TestSessionLocal):
            write_crawler_log(
                crawler_type="KEV",
                status="success",
                started_at=_T0,
                finished_at=_T1,
                inserted=3,
                updated=1,
            )

        record = db_session.query(CrawlerLog).first()
        assert record is not None
        assert record.crawler_type == "KEV"
        assert record.status == "success"
        assert record.inserted == 3
        assert record.updated == 1
        assert record.deleted == 0
        assert record.error_message is None
        assert record.duration_seconds == 90.0

    def test_writes_error_log(self, db_session):
        """エラーログが DB に書き込まれること。"""
        from tests.conftest import TestSessionLocal
        with patch("app.crawler_logs.writer.SessionLocal", TestSessionLocal):
            write_crawler_log(
                crawler_type="OSV",
                status="error",
                started_at=_T0,
                finished_at=_T1,
                error_message="Connection timeout",
            )

        record = db_session.query(CrawlerLog).first()
        assert record is not None
        assert record.crawler_type == "OSV"
        assert record.status == "error"
        assert record.error_message == "Connection timeout"
        assert record.inserted == 0

    def test_write_failure_does_not_raise(self):
        """DB 書き込み失敗時も例外を外に伝播させないこと。"""
        from unittest.mock import MagicMock
        mock_session = MagicMock()
        mock_session.return_value.add.side_effect = Exception("DB error")

        with patch("app.crawler_logs.writer.SessionLocal", mock_session):
            # 例外が発生しないことを確認
            write_crawler_log(
                crawler_type="KEV",
                status="success",
                started_at=_T0,
                finished_at=_T1,
            )

    def test_osv_log_includes_deleted(self, db_session):
        """OSV ログに deleted 件数が記録されること。"""
        from tests.conftest import TestSessionLocal
        with patch("app.crawler_logs.writer.SessionLocal", TestSessionLocal):
            write_crawler_log(
                crawler_type="OSV",
                status="success",
                started_at=_T0,
                finished_at=_T1,
                inserted=100,
                updated=50,
                deleted=30,
            )

        record = db_session.query(CrawlerLog).first()
        assert record.deleted == 30
        assert record.inserted == 100
        assert record.updated == 50


# ──────────────────────────────────────────────────────────────
# KEV クローラーとの統合（write_crawler_log 呼び出しを確認）
# ──────────────────────────────────────────────────────────────


class TestCrawlerLogIntegration:
    def test_kev_crawler_logs_on_success(self):
        """KEV クローラー成功時に write_crawler_log が呼ばれること。"""
        from unittest.mock import patch
        mock_entries = [{"cveID": "CVE-2024-0001", "vendorProject": "Test",
                         "product": "Product", "vulnerabilityName": "Vuln",
                         "shortDescription": "desc", "dateAdded": "2024-01-01"}]

        with patch("app.kev.crawler._fetch_cisa_kev", return_value=mock_entries), \
             patch("app.kev.crawler._upsert_vulnerabilities", return_value=(1, 0)), \
             patch("app.kev.crawler._delete_stale_kev_records", return_value=0), \
             patch("app.core.runner.crawler_runner.notify_success"), \
             patch("app.core.runner.crawler_runner.write_crawler_log") as mock_log, \
             patch("app.core.runner.crawler_runner.SessionLocal"), \
             patch("app.core.runner.crawler_runner.already_succeeded_recently", return_value=False):
            from app.kev.crawler import fetch_and_store_kev
            fetch_and_store_kev()

        mock_log.assert_called_once()
        call_kwargs = mock_log.call_args[1]
        assert call_kwargs["crawler_type"] == "KEV"
        assert call_kwargs["status"] == "success"
        assert call_kwargs["inserted"] == 1

    def test_kev_crawler_logs_on_error(self):
        """KEV クローラーエラー時に status=error で write_crawler_log が呼ばれること。"""
        from unittest.mock import patch

        import httpx

        with patch("app.kev.crawler._fetch_cisa_kev", side_effect=httpx.ConnectError("timeout")), \
             patch("app.core.runner.crawler_runner.notify_error"), \
             patch("app.core.runner.crawler_runner.write_crawler_log") as mock_log, \
             patch("app.core.runner.crawler_runner.SessionLocal"), \
             patch("app.core.runner.crawler_runner.already_succeeded_recently", return_value=False):
            from app.kev.crawler import fetch_and_store_kev
            try:
                fetch_and_store_kev()
            except Exception:
                pass

        mock_log.assert_called_once()
        call_kwargs = mock_log.call_args[1]
        assert call_kwargs["crawler_type"] == "KEV"
        assert call_kwargs["status"] == "error"
        assert call_kwargs["error_message"] is not None

    def test_osv_crawler_logs_on_success(self):
        """OSV クローラー成功時に write_crawler_log が呼ばれること。"""
        from unittest.mock import patch

        with patch("app.osv.crawler.query_packages_batch", return_value=[]), \
             patch("app.osv.crawler._delete_old_osv_records", return_value=5), \
             patch("app.core.runner.crawler_runner.notify_success"), \
             patch("app.core.runner.crawler_runner.write_crawler_log") as mock_log, \
             patch("app.core.runner.crawler_runner.SessionLocal"), \
             patch("app.core.runner.crawler_runner.already_succeeded_recently", return_value=False):
            from app.osv.crawler import fetch_and_store_osv
            fetch_and_store_osv()

        mock_log.assert_called_once()
        call_kwargs = mock_log.call_args[1]
        assert call_kwargs["crawler_type"] == "OSV"
        assert call_kwargs["status"] == "success"
        assert call_kwargs["deleted"] == 5



def test_crawler_type_column_fits_every_crawler_type():
    """CrawlerType の全値が crawler_type 列の長さに収まること。

    SQLite は文字数を検査しないため、本番（PostgreSQL）でしか表れない
    「value too long」（COMMITWATCH の実行記録が保存できなかった不具合）を、ここで防ぐ。
    """
    from typing import get_args

    max_length = CrawlerLog.__table__.c.crawler_type.type.length
    too_long = [t for t in get_args(CrawlerType) if len(t) > max_length]
    assert too_long == []


# ---------------------------------------------------------------------------
# 記録が書かれたことの通知（Issue #741。メトリクスの更新を、DB が起きているときに限るため）
# ---------------------------------------------------------------------------

class TestCrawlLoggedListeners:
    def _write(self):
        # write_crawler_log は内部で SessionLocal を使うため、テスト DB を注入する
        from tests.conftest import TestSessionLocal
        with patch("app.crawler_logs.writer.SessionLocal", TestSessionLocal):
            write_crawler_log("KEV", "success", _T0, _T1)

    def test_listener_is_called_after_the_log_is_committed(self, db_session):
        seen: list[int] = []

        # 呼ばれた時点で、記録がすでに DB にあること（先に通知すると、古い内容を読んでしまう）
        def listener():
            seen.append(db_session.query(CrawlerLog).count())

        add_crawl_logged_listener(listener)
        try:
            self._write()
        finally:
            remove_crawl_logged_listener(listener)
        assert seen == [1]

    def test_failing_listener_does_not_break_the_crawl_or_other_listeners(self, db_session):
        called: list[str] = []

        def broken():
            raise RuntimeError("boom")

        def healthy():
            called.append("ok")

        add_crawl_logged_listener(broken)
        add_crawl_logged_listener(healthy)
        try:
            self._write()  # 例外にならない
        finally:
            remove_crawl_logged_listener(broken)
            remove_crawl_logged_listener(healthy)
        assert called == ["ok"]
        assert db_session.query(CrawlerLog).count() == 1

    def test_listener_is_not_called_when_the_log_could_not_be_saved(self):
        called: list[str] = []

        def listener():
            called.append("x")

        add_crawl_logged_listener(listener)
        try:
            with patch("app.crawler_logs.writer.CrawlerLog", side_effect=RuntimeError("db down")):
                self._write()
        finally:
            remove_crawl_logged_listener(listener)
        assert called == []

    def test_adding_the_same_listener_twice_registers_it_once(self, db_session):
        called: list[str] = []

        def listener():
            called.append("x")

        add_crawl_logged_listener(listener)
        add_crawl_logged_listener(listener)
        try:
            self._write()
        finally:
            remove_crawl_logged_listener(listener)
        assert called == ["x"]
