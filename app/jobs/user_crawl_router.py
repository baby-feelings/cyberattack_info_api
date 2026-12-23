"""登録済みユーザー向け定期スキャン（Issue #227）の手動トリガー API ルーター。

POST /admin/user-crawl – GITHUB_USERNAME 以外の登録済みユーザー（Webhook登録済み）
全員分の DEPSCAN/CODESCAN/DEPSOPS をバックグラウンドで実行する。
"""

from fastapi import APIRouter

from app.auth.admin_trigger import add_task_trigger
from app.jobs.user_crawl_runner import run_user_crawls_for_all_accounts

admin_router = APIRouter(tags=["admin"])


add_task_trigger(
    admin_router, "/admin/user-crawl", name="trigger_user_crawl",
    source="USER_CRAWL",
    run=run_user_crawls_for_all_accounts,
    message="User crawl started in background",
    summary="登録済みユーザー向けDEPSCAN/CODESCAN/DEPSOPS手動実行（バックグラウンド）",
    description="GITHUB_USERNAME以外の、Slack Webhookを登録済みの全ユーザーを対象に "
    "DEPSCAN → CODESCAN → DEPSOPS を実行する（X-API-KEY必須）。",
)
