"""クローラー実行ログ書き込みユーティリティ。

KEV / OSV 両クローラーから呼ばれる共通ヘルパー。
メインのクロール処理とは独立したセッションを使い、
クロールがエラー終了した場合でもログが確実にコミットされるようにする。
"""
import logging
from collections.abc import Callable
from datetime import datetime

from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.core.types import CrawlerType
from app.crawler_logs.models import CrawlerLog
from app.crawler_logs.status import CrawlStatus

logger = logging.getLogger(__name__)

# 記録が書かれたときに呼ぶ処理（Observer）。メトリクスのキャッシュを捨てるなど。
# 書いた直後は DB が起きているため、DB を読む更新を、この時点に寄せられる（Issue #741）
_crawl_logged_listeners: list[Callable[[], None]] = []


def add_crawl_logged_listener(listener: Callable[[], None]) -> None:
    """記録が書かれたときに呼ぶ処理を登録する（同じものは 1 回だけ）。"""
    if listener not in _crawl_logged_listeners:
        _crawl_logged_listeners.append(listener)


def remove_crawl_logged_listener(listener: Callable[[], None]) -> None:
    """登録した処理を外す（テスト用）。"""
    if listener in _crawl_logged_listeners:
        _crawl_logged_listeners.remove(listener)


def _notify_crawl_logged() -> None:
    """登録された処理を呼ぶ。1 つが失敗しても、クロールと、ほかの処理を止めない。"""
    for listener in list(_crawl_logged_listeners):
        try:
            listener()
        except Exception as exc:
            logger.error("Crawl-logged listener failed: %s", exc, exc_info=True)


def write_crawler_log(
    crawler_type: CrawlerType,
    status: CrawlStatus,
    started_at: datetime,
    finished_at: datetime,
    inserted: int = 0,
    updated: int = 0,
    deleted: int = 0,
    error_message: str | None = None,
) -> None:
    """クローラー実行結果を crawler_logs テーブルに記録する。

    メイン処理のセッションとは別セッションを使うため、
    クロール失敗時でもログは確実にコミットされる。

    Args:
        crawler_type:  "KEV" / "OSV" / "DEPSCAN"
        status:        CrawlStatus（"success" または "error"）
        started_at:    クローラー開始日時（UTC）
        finished_at:   クローラー終了日時（UTC）
        inserted:      新規挿入件数
        updated:       更新件数
        deleted:       削除件数（OSV のみ）
        error_message: エラー時のメッセージ
    """
    duration = (finished_at - started_at).total_seconds()
    log_db: Session = SessionLocal()
    try:
        log = CrawlerLog(
            crawler_type=crawler_type,
            status=str(status),
            started_at=started_at,
            finished_at=finished_at,
            duration_seconds=duration,
            inserted=inserted,
            updated=updated,
            deleted=deleted,
            error_message=error_message,
        )
        log_db.add(log)
        log_db.commit()
        logger.info(
            "CrawlerLog saved: type=%s status=%s inserted=%d updated=%d deleted=%d "
            "duration=%.1fs",
            crawler_type, status, inserted, updated, deleted, duration,
        )
        # コミットのあとに通知する（先に通知すると、古い内容を読んでしまう）
        _notify_crawl_logged()
    except Exception as exc:
        # ログ書き込み失敗はアプリを止めない
        logger.error("Failed to write crawler log: %s", exc)
    finally:
        log_db.close()

