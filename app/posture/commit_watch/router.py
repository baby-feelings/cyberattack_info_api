"""コミットの監視の管理 API（手動実行。Issue #405）。

結果は Slack の通知で確認する（一覧の API は、持たない。
通知したコミットの内容を、DB に溜めないため）。
"""
from fastapi import APIRouter

from app.auth.admin_trigger import add_crawl_trigger
from app.core.types import CrawlerType
from app.posture.commit_watch.crawler import fetch_and_watch_commits

admin_router = APIRouter(tags=["admin"])


add_crawl_trigger(
    admin_router, "/admin/commit-watch-crawl", name="trigger_commit_watch",
    source=CrawlerType.COMMITWATCH,
    run=lambda force: fetch_and_watch_commits(force=force),
    message="Commit watch started in background",
    summary="コミットの監視（見慣れないコミッター・ワークフローの危険な変更）を手動実行",
    description="前回の確認以降のコミットを調べ、通常と違うものを管理者の Slack に知らせる処理を"
    "バックグラウンドで開始する（X-API-KEY 必須）。",
)
