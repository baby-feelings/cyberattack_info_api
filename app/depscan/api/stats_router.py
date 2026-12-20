"""DEPSCAN の統計 API ルーター。

GET /api/depscan/stats  – リポジトリ別・重要度別の統計情報（未解決分のみ集計）

認証は一覧（`app.depscan.api.router`）と同じく、`X-API-KEY` またはセッショントークンを受け付ける。
"""
import logging
from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.auth.api_key import require_api_key_or_session
from app.core.database import get_db
from app.core.findings.operating_status import OperatingQuery, apply_operating_status
from app.core.findings.owner_scope import restrict_to_owner
from app.core.schemas import SeverityStat
from app.depscan.api.priority import count_kev_listed
from app.depscan.models import DependencyFinding
from app.depscan.schemas import DependencyFindingStatsResponse, RepoStat
from app.posture.finding_exceptions.matching import not_excepted
from app.posture.finding_exceptions.models import KIND_DEPENDENCY

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/depscan", tags=["depscan"])


@router.get(
    "/stats",
    response_model=DependencyFindingStatsResponse,
    summary="依存ライブラリ脆弱性の統計情報",
    description="未解決の検知結果について、リポジトリ別件数・重要度別件数を返す。",
)
def get_depscan_stats(
    db: Annotated[Session, Depends(get_db)],
    forced_owner: Annotated[str | None, Depends(require_api_key_or_session)],
    operating: OperatingQuery = "all",
) -> DependencyFindingStatsResponse:
    """未解決の依存ライブラリ脆弱性を集計して返す。

    セッショントークン認証時は、ログイン中の GitHub ユーザー本人が所有する
    リポジトリのみに強制的に絞り込む。
    """
    base = db.query(DependencyFinding).filter(DependencyFinding.resolved_at.is_(None))
    base = restrict_to_owner(base, DependencyFinding.repo_full_name, forced_owner)
    base = apply_operating_status(base, DependencyFinding.repo_full_name, operating)
    # 例外（受容など）にした検知は、「要対応」の集計から外す（一覧では確認できる）
    base = not_excepted(base, KIND_DEPENDENCY)

    total = base.count()

    repo_rows = (
        base.with_entities(
            DependencyFinding.repo_full_name,
            func.count(DependencyFinding.id).label("cnt"),
        )
        .group_by(DependencyFinding.repo_full_name)
        .order_by(func.count(DependencyFinding.id).desc())
        .all()
    )
    repos = [RepoStat(repo_full_name=r[0], count=r[1]) for r in repo_rows]

    sev_rows = (
        base.with_entities(
            DependencyFinding.severity,
            func.count(DependencyFinding.id).label("cnt"),
        )
        .group_by(DependencyFinding.severity)
        .order_by(func.count(DependencyFinding.id).desc())
        .all()
    )
    severities = [SeverityStat(severity=r[0] or "N/A", count=r[1]) for r in sev_rows]

    exploited_count = count_kev_listed(db, base.all())

    logger.info("get_depscan_stats: total=%d, repos=%d", total, len(repos))
    return DependencyFindingStatsResponse(
        total=total, repos=repos, severities=severities, exploited_count=exploited_count,
    )
