"""DEPSCAN のリポジトリ資産コンテキスト API ルーター（Issue #131）。

GET /api/depscan/assets                          – 設定済みの資産コンテキストの一覧
PUT /admin/depscan/assets/{owner}/{repo}         – 資産コンテキストの設定（管理者用・Upsert）
"""
import logging
from typing import Annotated

from fastapi import APIRouter, Depends, Security
from sqlalchemy.orm import Session

from app.auth.api_key import require_api_key, require_api_key_or_session
from app.core.database import get_db
from app.core.findings.owner_scope import restrict_to_owner
from app.depscan.models import RepoAssetContext
from app.depscan.schemas import (
    RepoAssetContextIn,
    RepoAssetContextListResponse,
    RepoAssetContextOut,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/depscan", tags=["depscan"])

# 管理者用エンドポイント。prefix なし・require_api_key で保護する。
admin_router = APIRouter(tags=["admin"])


@router.get(
    "/assets",
    response_model=RepoAssetContextListResponse,
    summary="リポジトリ資産コンテキスト一覧取得",
    description="手動設定済みの資産コンテキスト（本番デプロイ済みか・インターネット公開か・"
    "重要度）を全件返す（Issue #131）。設定されていないリポジトリは含まれない。"
    "X-API-KEY（管理者）か、ログインのセッションが必要（公開キーは不可。Issue #737）。"
    "セッション認証のときは、本人所有のリポジトリのみ。",
)
def list_asset_contexts(
    db: Annotated[Session, Depends(get_db)],
    forced_owner: Annotated[str | None, Depends(require_api_key_or_session)],
) -> RepoAssetContextListResponse:
    """設定済みの資産コンテキストを返す。セッション認証時は本人所有のリポジトリのみ。"""
    query = restrict_to_owner(
        db.query(RepoAssetContext), RepoAssetContext.repo_full_name, forced_owner,
    )
    rows = query.order_by(RepoAssetContext.repo_full_name).all()
    return RepoAssetContextListResponse(
        data=[RepoAssetContextOut.model_validate(row) for row in rows],
    )


@admin_router.put(
    "/admin/depscan/assets/{owner}/{repo}",
    response_model=RepoAssetContextOut,
    dependencies=[Security(require_api_key)],
    summary="リポジトリ資産コンテキストの設定",
    description="本番デプロイ済みか・インターネット公開か・資産重要度を手動設定する"
    "（Issue #131。X-API-KEY 必須）。既存設定があれば上書きする（Upsert）。",
)
def set_asset_context(
    owner: str, repo: str, body: RepoAssetContextIn, db: Annotated[Session, Depends(get_db)],
) -> RepoAssetContextOut:
    """指定リポジトリの資産コンテキストを設定（Upsert）する。"""
    repo_full_name = f"{owner}/{repo}"
    existing = (
        db.query(RepoAssetContext)
        .filter(RepoAssetContext.repo_full_name == repo_full_name)
        .first()
    )
    if existing is None:
        existing = RepoAssetContext(repo_full_name=repo_full_name)
        db.add(existing)
    existing.is_production = body.is_production
    existing.is_internet_facing = body.is_internet_facing
    existing.importance = body.importance
    db.commit()
    db.refresh(existing)

    logger.info(
        "set_asset_context: repo=%s, is_production=%s, is_internet_facing=%s, importance=%r",
        repo_full_name, body.is_production, body.is_internet_facing, body.importance,
    )
    return RepoAssetContextOut.model_validate(existing)
