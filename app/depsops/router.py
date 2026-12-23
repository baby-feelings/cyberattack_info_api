"""DEPSOPS（Dependabot PR 自動運用）API ルーター。

GET /api/depsops – 判定履歴一覧（自動マージ・要確認）。リポジトリ・action でフィルタ可能。
                   latest_only=true で、PR ごとの最新の判定1行（現在の状態）だけを返す。
GET /api/depsops/stats – リポジトリ別の未解決PR件数（ダッシュボードの棒グラフ表示用）。
POST /admin/dependabot-ops – 手動トリガー（バックグラウンド）。
"""
import logging
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Security
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.auth.api_key import require_api_key, require_api_key_or_session
from app.core.database import get_db
from app.core.findings.operating_status import OperatingQuery, apply_operating_status
from app.core.findings.owner_scope import restrict_to_owner
from app.core.pagination import DEFAULT_PER_PAGE, MAX_PER_PAGE, paginate
from app.core.runner.background import run_in_background
from app.depsops.models import DependabotPrLog
from app.depsops.result import PrAction
from app.depsops.runner import run_dependabot_ops
from app.depsops.schemas import (
    DependabotPrLogListResponse,
    DependabotPrLogOut,
    DepsOpsStatsResponse,
    RepoStat,
)

logger = logging.getLogger(__name__)

# リポジトリ名・PR タイトルを返すため、公開キー（JS に埋め込まれる）は許可しない（Issue #737）。
# 管理者キー（全件）か、GitHub ログインのセッション（本人所有のリポジトリだけ）を要求する。
router = APIRouter(prefix="/api/depsops", tags=["depsops"])

# 管理者用エンドポイント（/admin/dependabot-ops）。prefix なし・require_api_key で保護する。
admin_router = APIRouter(tags=["admin"])


def _latest_rank():
    """(リポジトリ, PR番号) ごとに、判定日時が新しい順の順位（1 が最新の判定）。

    DEPSOPS は同じPRについて、判定が変わるたびに1行追加する履歴ログのため、
    「PRの現在の状態」は、PRごとの最新1行で決まる（一覧の latest_only と統計で共通）。
    """
    return func.row_number().over(
        partition_by=(DependabotPrLog.repo_full_name, DependabotPrLog.pr_number),
        order_by=(DependabotPrLog.processed_at.desc(), DependabotPrLog.id.desc()),
    )


@admin_router.post(
    "/admin/dependabot-ops",
    dependencies=[Security(require_api_key)],
    summary="Dependabot PR 自動運用（手動トリガーのみ・バックグラウンド）",
    description="DEPSCAN 対象の全リポジトリの Open な Dependabot PR を判定し、"
    "マイナー/パッチ更新かつ CI 設定ありでコンフリクトが無いものだけ自動マージする"
    "（X-API-KEY 必須）。それ以外は Slack に通知するのみで自動マージしない。"
    "結果は /api/crawler-logs（crawler_type=DEPSOPS）および /api/depsops で確認。",
    status_code=202,
)
def trigger_dependabot_ops(
    force: bool = Query(
        False, description="今日すでに成功実行済みでも強制的に再実行する（Issue #239）",
    ),
) -> dict:
    """Dependabot PR 自動運用（DEPSOPS）をバックグラウンドで実行する。"""
    logger.info("Manual DEPSOPS triggered via /admin/dependabot-ops (force=%s)", force)
    run_in_background("DEPSOPS", lambda: run_dependabot_ops(force=force))
    return {"message": "Dependabot PR operations started in background"}


@router.get(
    "",
    response_model=DependabotPrLogListResponse,
    summary="Dependabot PR 自動運用の判定履歴一覧取得",
    description="DEPSOPS が判定した Dependabot PR（自動マージ・要確認）の履歴を返す。"
    "リポジトリ・action（merged/flagged）でフィルタリング可能。"
    "latest_only=true で、PR ごとの最新の判定1行だけを返す。",
)
def list_depsops(
    db: Annotated[Session, Depends(get_db)],
    forced_owner: Annotated[str | None, Depends(require_api_key_or_session)],
    page: int = Query(1, ge=1, description="ページ番号（1始まり）"),
    per_page: int = Query(
        DEFAULT_PER_PAGE, ge=1, le=MAX_PER_PAGE, description="1ページあたりの件数",
    ),
    repo: str | None = Query(None, description="リポジトリ名絞り込み（例: owner/repo）"),
    action: str | None = Query(None, description="判定結果で絞り込み（merged / flagged）"),
    latest_only: bool = Query(
        False,
        description="true なら、PR ごとの最新の判定1行だけを返す（action は、その最新の状態で"
        "絞り込む）。false（既定）は、履歴の全行",
    ),
    operating: OperatingQuery = "all",
) -> DependabotPrLogListResponse:
    """DEPSOPS の判定履歴（自動マージ・要確認）を取得する。直近の処理日時順。"""
    # セッション認証のときは、ログイン中のユーザー本人のリポジトリだけに絞る
    query = restrict_to_owner(
        db.query(DependabotPrLog), DependabotPrLog.repo_full_name, forced_owner,
    )

    if latest_only:
        # 最新の判定を決めてから（action の絞り込みより前に）、その行だけに絞る。
        # 後に絞ると、最新が merged のPRの古い flagged 行が「未解決」に混ざる
        ranked = db.query(
            DependabotPrLog.id.label("log_id"), _latest_rank().label("latest_rank"),
        ).subquery()
        query = query.filter(
            DependabotPrLog.id.in_(db.query(ranked.c.log_id).filter(ranked.c.latest_rank == 1)),
        )

    if repo:
        query = query.filter(DependabotPrLog.repo_full_name == repo)
    if action:
        query = query.filter(DependabotPrLog.action == action)
    query = apply_operating_status(query, DependabotPrLog.repo_full_name, operating)

    total, items = paginate(query, page, per_page, DependabotPrLog.processed_at.desc())

    logger.info(
        "list_depsops: total=%d, page=%d, repo=%r, action=%r, latest_only=%s",
        total, page, repo, action, latest_only,
    )

    return DependabotPrLogListResponse(
        total=total,
        page=page,
        per_page=per_page,
        data=[DependabotPrLogOut.model_validate(item) for item in items],
    )


@router.get(
    "/stats",
    response_model=DepsOpsStatsResponse,
    summary="DEPSOPSの未解決PRをリポジトリ別に集計",
    description="最新の判定が action=flagged（要確認）のまま残っているPRを"
    "リポジトリ別に件数集計して返す（ダッシュボードの棒グラフ表示用）。",
)
def get_depsops_stats(
    db: Annotated[Session, Depends(get_db)],
    forced_owner: Annotated[str | None, Depends(require_api_key_or_session)],
    operating: OperatingQuery = "all",
) -> DepsOpsStatsResponse:
    """リポジトリ別の未解決（最新状態がflagged）PR件数を集計する。

    DEPSOPS は同じPRについて実行のたびに1行追加する append-only ログのため、
    「未解決」の判定には (repo_full_name, pr_number) ごとの最新1件のみを見る
    必要がある。全件をクライアントに転送して集計すると、履行が増えるにつれて
    ページング回数（往復レイテンシ）が増え続けて表示が遅くなる問題があったため
    （ダッシュボード側の `computeUnresolvedRepoStats` 相当をSQL側に移した）、
    `ROW_NUMBER() OVER (PARTITION BY repo_full_name, pr_number ORDER BY
    processed_at DESC)` で最新行のみに絞り込んでから集計する。
    """
    subq = db.query(
        DependabotPrLog.repo_full_name.label("repo_full_name"),
        DependabotPrLog.action.label("action"),
        _latest_rank().label("latest_rank"),
    ).subquery()

    unresolved = db.query(subq.c.repo_full_name, func.count().label("cnt")).filter(
        subq.c.latest_rank == 1, subq.c.action == PrAction.FLAGGED,
    )
    unresolved = apply_operating_status(unresolved, subq.c.repo_full_name, operating)
    # セッション認証のときは、ログイン中のユーザー本人のリポジトリだけに絞る
    unresolved = restrict_to_owner(unresolved, subq.c.repo_full_name, forced_owner)
    rows = (
        unresolved.group_by(subq.c.repo_full_name).order_by(func.count().desc()).all()
    )
    repos = [RepoStat(repo_full_name=r[0], count=r[1]) for r in rows]

    logger.info("get_depsops_stats: %d repos with unresolved PRs", len(repos))
    return DepsOpsStatsResponse(repos=repos)
