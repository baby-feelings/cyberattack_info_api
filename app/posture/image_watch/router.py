"""イメージの監視の API。

GET  /api/images               – 使っている Docker イメージの一覧（要更新が先頭）
POST /api/images/running       – サーバーからの稼働中のイメージの報告（報告専用の鍵）
POST /admin/image-watch-crawl  – 手動実行（管理者用キー）
"""
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.auth.admin_trigger import add_crawl_trigger
from app.auth.api_key import require_api_key_or_session
from app.core.database import get_db
from app.core.findings.operating_status import OperatingQuery
from app.core.types import CrawlerType
from app.posture.image_watch.crawler import fetch_and_watch_images
from app.posture.image_watch.releases import ImageState
from app.posture.image_watch.repository import RepoImageRepository
from app.posture.image_watch.running import ReportTarget, ReportTargets
from app.posture.image_watch.schemas import (
    RepoImageListResponse,
    RepoImageOut,
    RunningReportIn,
)

router = APIRouter(prefix="/api/images", tags=["images"])
admin_router = APIRouter(tags=["admin"])

# 並び順: 対応が要るもの・確認できていないものを先に
_STATE_ORDER = (
    ImageState.OUTDATED, ImageState.UNKNOWN, ImageState.UNMONITORED, ImageState.OK,
)


@router.get("", summary="使っている Docker イメージの一覧")
def list_images(
    db: Annotated[Session, Depends(get_db)],
    forced_owner: Annotated[str | None, Depends(require_api_key_or_session)],
    operating: OperatingQuery = "all",
) -> RepoImageListResponse:
    """compose ファイル・Dockerfile の Docker イメージと判定（セッション認証時は本人所有のみ）。"""
    # 件数が少ないため、全件を返す（同じ状態の中では、リポジトリ名の順のまま）
    rows = sorted(
        RepoImageRepository(db).all(owner=forced_owner, operating=operating),
        key=lambda row: _STATE_ORDER.index(ImageState(row.state)),
    )
    return RepoImageListResponse(
        total=len(rows),
        needs_action=sum(row.is_outdated for row in rows),
        data=[RepoImageOut.model_validate(row) for row in rows],
    )


_report_bearer = HTTPBearer(auto_error=False, description="稼働中のイメージの報告専用の鍵")


def require_report_token(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_report_bearer)],
) -> ReportTarget:
    """報告の鍵から、報告の対象を決める（本文では、対象を指定できない）。"""
    if credentials:
        target = ReportTargets.from_settings().find_by_token(credentials.credentials)
        if target:
            return target
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="報告の鍵が違います")


@router.post("/running", status_code=204, summary="稼働中のイメージの報告（サーバー用）")
def report_running_images(
    body: RunningReportIn,
    target: Annotated[ReportTarget, Depends(require_report_token)],
    db: Annotated[Session, Depends(get_db)],
) -> None:
    RepoImageRepository(db).save_report(
        target.repo_full_name, target.compose_path, [s.model_dump() for s in body.services],
    )


add_crawl_trigger(
    admin_router, "/admin/image-watch-crawl", name="trigger_image_watch",
    source=CrawlerType.IMAGEWATCH,
    run=lambda force: fetch_and_watch_images(force=force),
    message="Image watch started in background",
    summary="Docker イメージの監視の手動実行（バックグラウンド）",
    description="イメージの監視をバックグラウンドで実行する。結果は /api/crawler-logs で確認する。",
)
