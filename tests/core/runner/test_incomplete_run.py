"""一部を調べられなかった実行を、失敗として記録・通知するテスト。"""
from unittest.mock import patch

from app.core.runner.crawler_runner import CrawlJob
from app.core.types import CrawlerType

_RUNNER = "app.core.runner.crawler_runner"


class _Job(CrawlJob):
    crawler_type = CrawlerType.DEPSCAN
    notified = False

    def execute(self, db, counters):
        counters.skipped.add("u/b")
        counters.skipped.add("u/a")

    def after_success(self, counters):
        self.notified = True


def test_skipped_repos_are_logged_and_notified_but_results_are_still_reported():
    job = _Job()
    with patch(f"{_RUNNER}.write_crawler_log") as log, \
         patch(f"{_RUNNER}.notify_error") as notify:
        job.run(force=True)

    message = log.call_args.kwargs["error_message"]
    assert log.call_args.kwargs["status"] == "error"
    assert "u/a, u/b" in message
    notify.assert_called_once_with(CrawlerType.DEPSCAN, message)
    assert job.notified
