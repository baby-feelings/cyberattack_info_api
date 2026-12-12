"""CrawlStatus（クロール結果の列挙型）の特性テスト。"""
from datetime import timedelta
from unittest.mock import patch

from app.core.db_utils import now_utc
from app.crawler_logs.models import CrawlerLog
from app.crawler_logs.status import CrawlStatus
from app.crawler_logs.writer import write_crawler_log


def test_values_are_the_plain_strings_stored_in_db():
    assert CrawlStatus.SUCCESS == "success"
    assert CrawlStatus.ERROR == "error"
    assert [s.value for s in CrawlStatus] == ["success", "error"]


def test_writer_stores_the_status_as_a_plain_string(db_session):
    started = now_utc() - timedelta(seconds=3)
    from tests.conftest import TestSessionLocal

    # write_crawler_log は内部で SessionLocal を使うため、テスト DB を注入する
    with patch("app.crawler_logs.writer.SessionLocal", TestSessionLocal):
        write_crawler_log("KEV", CrawlStatus.SUCCESS, started, now_utc())
    stored = db_session.query(CrawlerLog).one()
    assert stored.status == "success"
    assert type(stored.status) is str  # noqa: E721 - 列挙型のまま保存されないことを確かめる
