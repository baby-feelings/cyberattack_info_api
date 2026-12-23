"""削除済みリポジトリのデータ削除（Issue #228）の手動トリガー API ルーター。

POST /admin/repo-cleanup – baby-feelings（GITHUB_USERNAME）向けに、GitHub上で
削除済みと確認できたリポジトリのDEPSCAN/CODESCAN/DEPSOPSデータをバックグラウンドで削除する。
"""

from fastapi import APIRouter

from app.auth.admin_trigger import add_task_trigger
from app.core.types import CrawlerType
from app.jobs.repo_cleanup import run_repo_cleanup

admin_router = APIRouter(tags=["admin"])


add_task_trigger(
    admin_router, "/admin/repo-cleanup", name="trigger_repo_cleanup",
    source=CrawlerType.CLEANUP,
    run=run_repo_cleanup,
    message="Repo cleanup started in background",
    summary="削除済みリポジトリのDEPSCAN/CODESCAN/DEPSOPSデータ削除を手動実行（バックグラウンド）",
    description="GitHub上で削除済みと確認できたリポジトリのデータのみを削除する"
    "（X-API-KEY必須）。アーカイブ化・可視性変更のみのリポジトリは対象外。",
)
