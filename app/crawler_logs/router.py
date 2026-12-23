"""クローラー実行ログ API ルーター。

GET /api/crawler-logs  – 実行履歴一覧（種別・件数・所要時間・成否）
"""
import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi import status as http_status
from sqlalchemy.orm import Session

from app.auth.api_key import resolve_read_access
from app.core.database import get_db
from app.core.types import CrawlerType
from app.crawler_logs.models import CrawlerLog
from app.crawler_logs.schemas import CrawlerLogOut

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/crawler-logs",
    tags=["crawler-logs"],
)

# 公開キー（JS に埋め込まれ、誰でも取り出せる）に見せるクローラーの種類。
# それ以外（DEPSCAN・CODESCAN・DEPSOPS など）は、内部のジョブの実行状況なので、
# 管理者キーかログインのセッションにだけ見せる（Issue #739）
PUBLIC_CRAWLER_TYPES = (CrawlerType.KEV, CrawlerType.OSV)


def _to_out(record: CrawlerLog, *, show_error: bool) -> CrawlerLogOut:
    """CrawlerLog ORM モデルを CrawlerLogOut スキーマに変換する。

    `show_error` が False（公開キー）のときは、`error_message` を返さない。
    エラー文には、リポジトリ名などの内部情報が混ざることがあるため（Issue #737）。
    """
    return CrawlerLogOut(
        id=record.id,
        crawler_type=record.crawler_type,
        status=record.status,
        started_at=record.started_at.isoformat(),
        finished_at=record.finished_at.isoformat(),
        duration_seconds=record.duration_seconds,
        inserted=record.inserted,
        updated=record.updated,
        deleted=record.deleted,
        error_message=record.error_message if show_error else None,
    )


@router.get(
    "",
    response_model=list[CrawlerLogOut],
    summary="クローラー実行ログ一覧",
    description=(
        "KEV / OSV クローラーの実行履歴を新しい順に返す。"
        "`crawler_type` で絞り込み可能（KEV / OSV）。"
    ),
)
def list_crawler_logs(
    db: Annotated[Session, Depends(get_db)],
    access: Annotated[str, Depends(resolve_read_access)],
    crawler_type: str | None = Query(
        None, description="絞り込み: KEV / OSV（省略時は両方）"
    ),
    limit: int = Query(30, ge=1, le=100, description="取得件数（最大 100）"),
    status: str | None = Query(
        None, description="絞り込み: success / error（省略時は両方）"
    ),
) -> list[CrawlerLogOut]:
    """クローラー実行ログを新しい順に一覧返す。"""
    query = db.query(CrawlerLog)

    # 公開キーには、KEV / OSV の行だけを返す（それ以外の種別を指定したら 403）
    if access == "public":
        if crawler_type and crawler_type.upper() not in PUBLIC_CRAWLER_TYPES:
            raise HTTPException(
                status_code=http_status.HTTP_403_FORBIDDEN,
                detail="This crawler type requires an admin key or a login session.",
            )
        query = query.filter(CrawlerLog.crawler_type.in_(PUBLIC_CRAWLER_TYPES))

    # クローラー種別フィルタ（大文字統一）
    if crawler_type:
        query = query.filter(CrawlerLog.crawler_type == crawler_type.upper())

    # 実行結果フィルタ
    if status:
        query = query.filter(CrawlerLog.status == status.lower())

    records = (
        query.order_by(CrawlerLog.started_at.desc())
        .limit(limit)
        .all()
    )

    logger.info(
        "list_crawler_logs: crawler_type=%r status=%r limit=%d → %d records",
        crawler_type, status, limit, len(records),
    )
    # 管理者キーのときだけ、エラー文を返す（公開キーには返さない）
    show_error = access == "admin"
    return [_to_out(r, show_error=show_error) for r in records]
