"""依存ライブラリ脆弱性スキャン（DEPSCAN）API ルーター。

GET /api/depscan        – 検知結果一覧（リポジトリ・エコシステム・重要度・解決状態でフィルタ）
POST /admin/depscan-crawl – 依存ライブラリ脆弱性スキャンの手動実行（管理者用）

統計は `stats_router`、資産コンテキストは `asset_context_router`、SBOM は `sbom_router` に分けている
（URL は変わらない）。

認証は `X-API-KEY`（フルアクセス）または `Authorization: Bearer <セッショントークン>`
（GitHub ログイン経由。本人所有リポジトリのみに強制的に絞り込む）のいずれかを受け付ける。
"""
import logging
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Security
from sqlalchemy.orm import Session

from app.auth.api_key import require_api_key, require_api_key_or_session
from app.core.database import get_db
from app.core.pagination import DEFAULT_PER_PAGE, MAX_PER_PAGE, paginate
from app.core.runner.background import run_in_background
from app.depscan.api.filters import DepscanListFilter
from app.depscan.api.priority import (
    compute_priority_reasons,
    fetch_asset_context_map,
    fetch_kev_map,
)
from app.depscan.export.sbom import build_purl
from app.depscan.models import DependencyFinding
from app.depscan.scan.crawler import fetch_and_scan_dependencies
from app.depscan.schemas import (
    DependencyFindingListResponse,
    DependencyFindingOut,
)
from app.posture.finding_exceptions.matching import exception_map, key_of_finding
from app.posture.finding_exceptions.models import KIND_DEPENDENCY
from app.posture.finding_exceptions.schemas import FindingExceptionSummary

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/depscan", tags=["depscan"])

# 管理者用エンドポイント（/admin/depscan-crawl）。prefix なし・require_api_key で保護する。
admin_router = APIRouter(tags=["admin"])


@admin_router.post(
    "/admin/depscan-crawl",
    dependencies=[Security(require_api_key)],
    summary="依存ライブラリ脆弱性スキャン手動実行（バックグラウンド）",
    description="GitHub 上の対象リポジトリのロックファイルを OSV API と照合する処理を"
    "バックグラウンドで開始する（X-API-KEY 必須）。結果は /api/crawler-logs で確認。",
    status_code=202,
)
def trigger_depscan_crawl(
    force: bool = Query(
        False, description="今日すでに成功実行済みでも強制的に再実行する（Issue #239）",
    ),
) -> dict:
    """依存ライブラリ脆弱性スキャナーをバックグラウンドで実行する。"""
    logger.info("Manual DEPSCAN triggered via /admin/depscan-crawl (force=%s)", force)
    run_in_background("DEPSCAN", lambda: fetch_and_scan_dependencies(force=force))
    return {"message": "Dependency vulnerability scan started in background"}

# `X-API-KEY` または `Authorization: Bearer <session token>` を検証する。
# 検証ロジック自体は app.auth.api_key.require_api_key_or_session に共通化されている
# （DRY原則）。DEPSCAN はその戻り値（セッション認証時はログインユーザー名、API
# キー認証時は None）を、呼び出し側で本人所有リポジトリへの絞り込みに使う。
_resolve_access = require_api_key_or_session


@router.get(
    "",
    response_model=DependencyFindingListResponse,
    summary="依存ライブラリ脆弱性の検知結果一覧取得",
    description="リポジトリ・エコシステム・重要度・解決状態でフィルタリング可能。",
)
def list_depscan(
    db: Annotated[Session, Depends(get_db)],
    forced_owner: Annotated[str | None, Depends(_resolve_access)],
    page: int = Query(1, ge=1, description="ページ番号（1始まり）"),
    per_page: int = Query(
        DEFAULT_PER_PAGE, ge=1, le=MAX_PER_PAGE, description="1ページあたりの件数",
    ),
    flt: DepscanListFilter = Depends(),
) -> DependencyFindingListResponse:
    """依存ライブラリ脆弱性の検知結果を取得する。

    セッショントークン認証時は `owner` クエリパラメータの指定に関わらず、
    ログイン中の GitHub ユーザー本人が所有するリポジトリのみに強制的に絞り込む。
    """
    flt.restrict_to_owner(forced_owner)
    query = flt.apply(db.query(DependencyFinding))

    total, items = paginate(query, page, per_page, DependencyFinding.detected_at.desc())

    logger.info(
        "list_depscan: total=%d, page=%d, repo=%r, owner=%r, ecosystem=%r, "
        "severity=%r, resolved=%r",
        total, page, flt.repo, flt.owner, flt.ecosystem, flt.severity, flt.resolved,
    )

    asset_context_map = fetch_asset_context_map(
        db, {item.repo_full_name for item in items},
    )
    exceptions = exception_map(db, KIND_DEPENDENCY, {item.repo_full_name for item in items})
    kev_map = fetch_kev_map(db, items)

    data = []
    for item in items:
        asset_context = asset_context_map.get(item.repo_full_name)
        exception_key = key_of_finding(KIND_DEPENDENCY, item)
        exception = exceptions.get((item.repo_full_name, exception_key))
        data.append(DependencyFindingOut.model_validate(item).model_copy(update={
            "exception_key": exception_key,
            "exception": FindingExceptionSummary.model_validate(exception) if exception else None,
            "asset_context": asset_context,
            "priority_reasons": compute_priority_reasons(item, asset_context, kev_map),
            "purl": build_purl(item.ecosystem, item.package_name, item.installed_version),
        }))

    return DependencyFindingListResponse(
        total=total, page=page, per_page=per_page, open_total=flt.open_total(db), data=data,
    )
