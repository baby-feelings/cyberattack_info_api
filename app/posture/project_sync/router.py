"""GitHub Projects への自動追加（PROJSYNC）の管理用 API ルーター。

POST /admin/project-sync-crawl – 手動実行（バックグラウンド。X-API-KEY 必須）
"""
from fastapi import APIRouter

from app.auth.admin_trigger import add_crawl_trigger
from app.core.types import CrawlerType
from app.posture.project_sync.crawler import sync_project_items

admin_router = APIRouter(tags=["admin"])


add_crawl_trigger(
    admin_router, "/admin/project-sync-crawl", name="trigger_project_sync",
    source=CrawlerType.PROJSYNC,
    run=lambda force: sync_project_items(force=force),
    message="Project sync started in background",
    summary="GitHub Projects への Issue・PR の追加を手動実行（バックグラウンド）",
)
