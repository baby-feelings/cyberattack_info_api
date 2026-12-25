"""クローラー種別を足したときの、通知の設定の足し忘れを検知するテスト。"""
from app.core.notifications.base import CRAWLER_LABELS
from app.core.notifications.dashboard_links import _CRAWLER_TARGETS
from app.core.types import CrawlerType


def test_every_type_has_a_label_for_notifications():
    # CLEANUP は、変化・検知の通知を送らない
    assert set(CrawlerType) - set(CRAWLER_LABELS) == {CrawlerType.CLEANUP}


def test_types_without_a_screen_are_listed_here():
    """専用の画面が無い種別だけが、通知からダッシュボードのトップを開く。"""
    assert set(CrawlerType) - set(_CRAWLER_TARGETS) == {
        CrawlerType.CLEANUP, CrawlerType.COMMITWATCH, CrawlerType.PROJSYNC, CrawlerType.DBBACKUP,
    }


def test_values_equal_the_stored_strings():
    assert all(member == member.name and str(member) == member.name for member in CrawlerType)
