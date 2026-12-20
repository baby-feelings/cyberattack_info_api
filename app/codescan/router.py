"""自アプリのコード脆弱性診断（CODESCAN）API ルーター。

GET /api/codescan        – 検知結果一覧（リポジトリ・重要度・解決状態・CVSS下限でフィルタ）
GET /api/codescan/stats  – リポジトリ別・重要度別の統計情報（未解決分のみ集計）

ダッシュボードの「依存ライブラリ」「コードと設定」タブ間でセッションを共有し、
両方とも GitHub ログインを必須にする（Issue #219）ため、
`app.auth.api_key.require_api_key_or_session`（`X-API-KEY` または
GitHub ログインセッション JWT のいずれかを要求する共通認証）で保護する。

検知結果にはリポジトリ名・脆弱な箇所が含まれるため、DEPSCAN と同様に、セッション認証時は
戻り値（ログインユーザー名）で本人所有リポジトリのみに強制的に絞り込む。他のユーザーが
自分のリポジトリの検知結果を閲覧できてはならないため（API キー認証時は絞り込まない）。
"""
import logging
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Security
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.auth.api_key import require_api_key, require_api_key_or_session
from app.codescan.crawler import fetch_and_scan_code
from app.codescan.filters import CodescanListFilter
from app.codescan.models import CodeFinding
from app.codescan.schemas import (
    CodeFindingListResponse,
    CodeFindingOut,
    CodeFindingStatsResponse,
    CodescanCrawlResponse,
    RepoStat,
)
from app.codescan.tool_catalog import default_catalog
from app.codescan.tool_stats import ToolStatsBuilder
from app.core.database import get_db
from app.core.findings.operating_status import OperatingQuery, apply_operating_status
from app.core.pagination import DEFAULT_PER_PAGE, MAX_PER_PAGE, paginate
from app.core.runner.background import run_in_background
from app.core.schemas import SeverityStat
from app.posture.finding_exceptions.matching import exception_map, key_of_finding, not_excepted
from app.posture.finding_exceptions.models import KIND_CODE
from app.posture.finding_exceptions.schemas import FindingExceptionSummary

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/codescan", tags=["codescan"])

# 管理者用エンドポイント（/admin/codescan-crawl）。prefix なし・require_api_key で保護する。
admin_router = APIRouter(tags=["admin"])


@admin_router.post(
    "/admin/codescan-crawl",
    dependencies=[Security(require_api_key)],
    summary="自アプリコード脆弱性スキャン手動実行（バックグラウンド）",
    description="GitHub 上の対象リポジトリのソースコードを Semgrep で静的解析する処理を"
    "バックグラウンドで開始する（X-API-KEY 必須）。結果は /api/crawler-logs で確認。",
    status_code=202,
)
def trigger_codescan_crawl(
    force: bool = Query(
        False, description="今日すでに成功実行済みでも強制的に再実行する（Issue #239）",
    ),
) -> CodescanCrawlResponse:
    """自アプリコード脆弱性スキャナーをバックグラウンドで実行する。"""
    logger.info("Manual CODESCAN triggered via /admin/codescan-crawl (force=%s)", force)
    run_in_background("CODESCAN", lambda: fetch_and_scan_code(force=force))
    return CodescanCrawlResponse(message="Code vulnerability scan started in background")


@router.get(
    "",
    response_model=CodeFindingListResponse,
    summary="自アプリコード脆弱性の検知結果一覧取得",
    description="リポジトリ・重要度・解決状態・CVSS下限値でフィルタリング可能。"
    "GitHub ログイン必須（DEPSCAN とセッション共有）。",
)
def list_codescan(
    db: Annotated[Session, Depends(get_db)],
    forced_owner: Annotated[str | None, Depends(require_api_key_or_session)],
    page: int = Query(1, ge=1, description="ページ番号（1始まり）"),
    per_page: int = Query(
        DEFAULT_PER_PAGE, ge=1, le=MAX_PER_PAGE, description="1ページあたりの件数",
    ),
    flt: CodescanListFilter = Depends(),
) -> CodeFindingListResponse:
    """自アプリのコード脆弱性検知結果を取得する。

    セッショントークン認証時は `owner` クエリパラメータの指定に関わらず、ログイン中の
    GitHub ユーザー本人が所有するリポジトリのみに強制的に絞り込む（DEPSCAN と同じ。
    他のユーザーに自分のリポジトリの検知結果を見せないため）。
    """
    flt.restrict_to_owner(forced_owner)
    query = flt.apply(db.query(CodeFinding))

    total, items = paginate(query, page, per_page, CodeFinding.detected_at.desc())

    logger.info(
        "list_codescan: total=%d, page=%d, repo=%r, owner=%r, severity=%r, "
        "resolved=%r, min_cvss=%r",
        total, page, flt.repo, flt.owner, flt.severity, flt.resolved, flt.min_cvss,
    )

    exceptions = exception_map(db, KIND_CODE, {item.repo_full_name for item in items})
    data = []
    for item in items:
        exception_key = key_of_finding(KIND_CODE, item)
        exception = exceptions.get((item.repo_full_name, exception_key))
        data.append(CodeFindingOut.model_validate(item).model_copy(update={
            "exception_key": exception_key,
            "exception": FindingExceptionSummary.model_validate(exception) if exception else None,
        }))
    return CodeFindingListResponse(
        total=total, page=page, per_page=per_page, open_total=flt.open_total(db), data=data,
    )


def _count_by(query: Any, column: Any) -> dict[str, int]:
    """検知のクエリを、指定した列（リポジトリ名・ツール名）ごとの件数に集計する。"""
    rows = query.with_entities(column, func.count(CodeFinding.id)).group_by(column).all()
    return {row[0]: row[1] for row in rows}


def _count_by_repo(query: Any) -> dict[str, int]:
    """検知のクエリを、リポジトリ名ごとの件数に集計する。"""
    return _count_by(query, CodeFinding.repo_full_name)


@router.get(
    "/stats",
    response_model=CodeFindingStatsResponse,
    summary="自アプリコード脆弱性の統計情報",
    description="未解決の検知結果について、リポジトリ別件数・重要度別件数を返す。"
    "GitHub ログイン必須（DEPSCAN とセッション共有）。",
)
def get_codescan_stats(
    db: Annotated[Session, Depends(get_db)],
    forced_owner: Annotated[str | None, Depends(require_api_key_or_session)],
    operating: OperatingQuery = "all",
) -> CodeFindingStatsResponse:
    """未解決の自アプリコード脆弱性を集計して返す。

    セッショントークン認証時は、ログイン中の GitHub ユーザー本人が所有するリポジトリのみに
    強制的に絞り込む。
    """
    base = db.query(CodeFinding).filter(CodeFinding.resolved_at.is_(None))
    if forced_owner is not None:
        base = base.filter(CodeFinding.repo_full_name.like(f"{forced_owner}/%"))
    base = apply_operating_status(base, CodeFinding.repo_full_name, operating)
    # 例外（受容など）にした検知は、「要対応」の件数・重要度別から外す。
    # ただし一覧には出るため、リポジトリ別では、例外の件数も別に数える（画面の食い違いを防ぐ）
    all_counts = _count_by_repo(base)
    all_tool_counts = _count_by(base, CodeFinding.tool)
    base = not_excepted(base, KIND_CODE)
    total = base.count()

    action_counts = _count_by_repo(base)
    tool_stats = ToolStatsBuilder(default_catalog()).build(
        all_tool_counts, _count_by(base, CodeFinding.tool),
    )
    repos = sorted(
        (
            RepoStat(
                repo_full_name=repo,
                count=action_counts.get(repo, 0),
                excepted_count=all_count - action_counts.get(repo, 0),
            )
            for repo, all_count in all_counts.items()
        ),
        # 対応が必要な件数の多い順。同数なら、例外を含む総数の多い順、さらにリポジトリ名順
        key=lambda r: (-r.count, -(r.count + r.excepted_count), r.repo_full_name),
    )
    excepted_total = sum(r.excepted_count for r in repos)

    sev_rows = (
        base.with_entities(
            CodeFinding.severity,
            func.count(CodeFinding.id).label("cnt"),
        )
        .group_by(CodeFinding.severity)
        .order_by(func.count(CodeFinding.id).desc())
        .all()
    )
    severities = [SeverityStat(severity=r[0] or "N/A", count=r[1]) for r in sev_rows]

    logger.info(
        "get_codescan_stats: total=%d, excepted=%d, repos=%d", total, excepted_total, len(repos),
    )
    return CodeFindingStatsResponse(
        total=total, excepted_total=excepted_total, repos=repos, severities=severities,
        tools=tool_stats,
    )
