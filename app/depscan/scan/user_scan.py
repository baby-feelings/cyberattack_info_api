"""GitHub ログイン経由のオンデマンド DEPSCAN スキャンモジュール。

`app.depscan.scan.crawler` の毎日の定期実行（`GITHUB_USERNAME` 専用）とは独立した経路。
DEPSCAN ダッシュボードにログインした任意の GitHub アカウント自身のリポジトリを
その場でスキャンし、進捗を `UserScan` テーブルに記録する。crawler_logs への記録は
（baby-feelings 向けの毎日クロールとは異なる経路のため）一切行わない。

Slack 通知・GitHub Issue 起票は、Issue #227 でダッシュボードから Slack Webhook を
登録できるようになったのに伴い、**そのユーザー自身が通知を有効にして登録している
場合のみ**行うよう変更した（未登録のユーザーがログインしただけで無関係な通知や
Issue が飛ぶと驚きになるため、Principle of Least Astonishment を優先し、
登録済みユーザーにのみオプトインで有効化する）。
"""
import logging
from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.auth.account_store import get_webhook_for_user
from app.core.database import SessionLocal
from app.core.db_utils import as_utc, now_utc
from app.core.runner.crawler_runner import CrawlCounters
from app.core.runner.user_scan import UserScanJob
from app.core.types import CrawlerType
from app.depscan.inventory import RepoDependencyRepository
from app.depscan.issues.issue_management import file_github_issues
from app.depscan.issues.notifier import notify_dependency_findings
from app.depscan.models import UserScan
from app.depscan.repository import DependencyFindingRepository
from app.depscan.scan.finding_builder import build_findings
from app.depscan.scan.manifests import collect_dependencies
from app.depscan.scan.status import ScanStatus

logger = logging.getLogger(__name__)

# オンデマンドスキャンの再実行間隔。直近のスキャンがこの時間内に完了していれば
# 再スキャンせず、DB に保存済みの結果をそのまま返す（baby-feelings 向けの毎日
# クロールと同様、1日1回程度の頻度で十分という運用方針に合わせる）
RESCAN_INTERVAL_HOURS = 24

# "running" のまま停滞しているとみなすまでの時間。デプロイ等でアプリの
# プロセス自体が再起動されると、run_depscan_for_user を実行中の daemon スレッドは
# 例外を送出する間も finally が実行される間もなく強制終了される。その場合
# UserScan.status は "running" のまま永久に残り、should_rescan_for_user が
# 常に False を返し続けて当該ユーザーは二度と再スキャンできなくなってしまう
# （実際に本番で発生した事故）。一定時間を超えても running のままなら、
# スレッドが失われたとみなし stale 扱いにして再スキャンを許可する。
STALE_RUNNING_THRESHOLD_MINUTES = 15


def get_user_scan_status(db: Session, username: str) -> UserScan | None:
    """指定ユーザーの直近のオンデマンドスキャン状況を取得する。"""
    return db.query(UserScan).filter(UserScan.username == username).first()


def _older_than(dt: Any, minutes: int = 0, hours: int = 0) -> bool:
    """dt が指定した経過時間より古いかを判定する。

    SQLite は DateTime(timezone=True) でもtz情報を保持せず naive で返すため、
    PostgreSQL（本番）・SQLite（開発/テスト）どちらでも比較できるよう補完する。
    """
    cutoff = now_utc() - timedelta(hours=hours, minutes=minutes)
    return as_utc(dt) < cutoff


def should_rescan_for_user(db: Session, username: str) -> bool:
    """ログインしたユーザーに対し、オンデマンドスキャンを再実行すべきか判定する。

    - 直近のスキャン記録が無い、またはエラー終了している場合 → 再スキャンする
    - 実行中かつ `STALE_RUNNING_THRESHOLD_MINUTES` 以内なら → 重複起動を避けるため
      再スキャンしない
    - 実行中のまま `STALE_RUNNING_THRESHOLD_MINUTES` を超えていれば → プロセス再起動等で
      スレッドが失われた stale 状態とみなし再スキャンする
    - 完了済みで `RESCAN_INTERVAL_HOURS` 時間以内なら → 再スキャンしない（DB参照のみ）
    """
    scan = get_user_scan_status(db, username)
    if scan is None or scan.status == ScanStatus.ERROR:
        return True
    if scan.status == ScanStatus.RUNNING:
        return _older_than(scan.started_at, minutes=STALE_RUNNING_THRESHOLD_MINUTES)
    return _older_than(scan.started_at, hours=RESCAN_INTERVAL_HOURS)


def _set_user_scan_status(
    db: Session,
    username: str,
    status: ScanStatus,
    started_at: Any,
    repos_scanned: int = 0,
    error_message: str | None = None,
) -> None:
    scan = db.query(UserScan).filter(UserScan.username == username).first()
    finished_at = now_utc() if status.is_finished else None
    if scan is None:
        scan = UserScan(
            username=username,
            status=status,
            repos_scanned=repos_scanned,
            started_at=started_at,
            finished_at=finished_at,
            error_message=error_message,
        )
        db.add(scan)
    else:
        scan.status = status
        scan.repos_scanned = repos_scanned
        scan.started_at = started_at
        scan.finished_at = finished_at
        scan.error_message = error_message
    db.commit()


class DepscanUserScan(UserScanJob):
    """ログインしたユーザー自身のリポジトリのオンデマンド DEPSCAN。進捗は `UserScan` に記録する。"""

    source = CrawlerType.DEPSCAN
    scope = "on-demand for"

    def __init__(self, username, token, session_factory):
        super().__init__(username, token, session_factory)
        self.started_at = now_utc()

    def execute(self, db: Session) -> None:
        _set_user_scan_status(db, self.username, ScanStatus.RUNNING, started_at=self.started_at)

        collected = collect_dependencies(self.token)
        dep_to_repos, repo_visibility = collected.dependencies, collected.visibility
        repos_scanned = len(collected.scanned_repos)
        # 依存の全量（SBOM・横断検索用）の保存失敗はスキャン全体を失敗させない
        with self.guard("save dependency inventory"):
            RepoDependencyRepository(db).replace(dep_to_repos, collected.scanned_repos)
        records = build_findings(dep_to_repos, repo_visibility)
        result = DependencyFindingRepository(db).sync(
            records, repo_owner_prefix=self.username, keep_repos=collected.failed_repos,
        )
        new_count, new_snapshots = result.inserted, result.new_snapshots

        # Slack通知・GitHub Issue起票は、本人が通知を有効にして登録している場合のみ
        # 行う（未登録ユーザーがログインしただけでは一切通知しない既存方針を維持）
        webhook = get_webhook_for_user(db, self.username)
        if webhook:
            notify_dependency_findings(new_snapshots, recipients=[webhook])
            with self.guard("file GitHub issues"):
                file_github_issues(new_snapshots, self.token)

        # 読めなかったリポジトリがあれば、完了とはしない（次のログインで再実行する）
        counters = CrawlCounters(skipped=collected.failed_repos)
        incomplete = counters.incomplete_message()
        _set_user_scan_status(
            db, self.username, ScanStatus.ERROR if incomplete else ScanStatus.DONE,
            started_at=self.started_at, repos_scanned=repos_scanned, error_message=incomplete,
        )
        logger.info(
            "=== %s completed: repos=%d, new=%d ===", self.tag, repos_scanned, new_count,
        )

    def on_error(self, db: Session, exc: Exception) -> None:
        _set_user_scan_status(
            db, self.username, ScanStatus.ERROR, started_at=self.started_at, error_message=str(exc),
        )


def run_depscan_for_user(username: str, token: str) -> None:
    """GitHub ログインしたユーザー自身のリポジトリをオンデマンドでスキャンする。

    `fetch_and_scan_dependencies`（baby-feelings 向けの毎日の定期実行）とは独立した
    エントリポイント。進捗は `UserScan` テーブルに記録し、フロントエンドが
    `GET /auth/scan-status` でポーリングできるようにする。`app.jobs.user_crawl_runner`
    （登録済み他ユーザーの定期実行、Issue #227）からも同じ関数を再利用する。
    """
    DepscanUserScan(username, token, SessionLocal).run()
