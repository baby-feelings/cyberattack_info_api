"""依存ライブラリ脆弱性スキャナー（DEPSCAN）のジョブの組み立て。

GitHub 上の自作アプリ全リポジトリのロックファイルを取得・パースし、OSV API とリアルタイム照合して
脆弱な依存パッケージを検知する。検知結果は DependencyFinding テーブルに保存し、新規分のみ
Slack 通知する。APScheduler から毎日呼び出される。

このモジュールは実行の流れ（`_DepscanJob`。`CrawlJob` の Template Method）の組み立てだけを担う。
役割ごとの実装は次にある。

- `manifests`: ロックファイルの収集とパース
- `inventory`: 依存の全量の永続化（SBOM・横断検索用）
- `finding_builder`: OSV への照合と検知レコードの構築
- `reachability_scan`: 到達可能性（import レベル）の付与
- `unmatched_kev`: OSV が依存に紐付けない KEV 勧告の「要確認の候補」（検知には混ぜず、管理者へ通知）
- `repository`: 検知結果の永続化（Upsert・解決済み化・保持期間超過の削除）
"""
import logging
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.notifications.crawler import notify_error
from app.core.runner.crawler_runner import CrawlCounters, CrawlJob
from app.core.types import CrawlerType
from app.depscan.inventory import RepoDependencyRepository
from app.depscan.issues.issue_management import close_resolved_repo_issues, file_github_issues
from app.depscan.issues.notifier import notify_dependency_findings
from app.depscan.repository import DependencyFindingRepository
from app.depscan.scan.finding_builder import build_findings
from app.depscan.scan.manifests import collect_dependencies
from app.depscan.scan.reachability_scan import apply_reachability
from app.depscan.scan.unmatched_kev import UnmatchedKevCandidate, UnmatchedKevFinder
from app.depscan.scan.unmatched_kev_notifier import notify_unmatched_kev
from app.posture.finding_exceptions.matching import drop_excepted
from app.posture.finding_exceptions.models import KIND_DEPENDENCY

logger = logging.getLogger(__name__)


class _DepscanJob(CrawlJob):
    """DEPSCAN の1回分の実行（`CrawlJob` のサブクラス）。

    `CrawlCounters` へのマッピング: inserted=新規検知件数、updated=保持期間超過の実削除件数、
    deleted=今回解決済みにした件数。戻り値は (新規検知, 解決済み, スキャンしたリポジトリ数)。
    """

    crawler_type = CrawlerType.DEPSCAN

    def __init__(self) -> None:
        self.new_snapshots: list[dict[str, Any]] = []
        self.unmatched_kev: list[UnmatchedKevCandidate] = []
        self.repos_scanned = 0

    def execute(self, db: Session, counters: CrawlCounters) -> None:
        collected = collect_dependencies(settings.GITHUB_TOKEN)
        dep_to_repos, repo_visibility = collected.dependencies, collected.visibility
        self.repos_scanned = len(collected.scanned_repos)
        counters.skipped |= collected.failed_repos
        logger.info(
            "DEPSCAN: %d repos scanned, %d unique (ecosystem,package,version) found",
            self.repos_scanned, len(dep_to_repos),
        )

        # 依存の全量（SBOM・横断検索用）の保存失敗はクロール全体を失敗させない
        try:
            RepoDependencyRepository(db).replace(dep_to_repos, collected.scanned_repos)
        except Exception as exc:
            logger.error("Failed to save dependency inventory: %s", exc, exc_info=True)
            # ログだけでは気づけないため、管理者の Slack にも知らせる（スキャンは成功扱いで続ける。
            # SBOM・依存の検索は、次回のスキャンまで、前回の内容のままになる）
            notify_error(CrawlerType.DEPSCAN, f"依存の全量（SBOM）の保存に失敗しました: {exc}")

        records = build_findings(dep_to_repos, repo_visibility)

        # OSV が依存に紐付けない KEV 勧告の候補の確認失敗はクロール全体を失敗させない（Issue #695）
        try:
            detected_cves = {cve for record in records for cve in record.get("cve_ids", [])}
            self.unmatched_kev = UnmatchedKevFinder(db).find(dep_to_repos, detected_cves)
        except Exception as exc:
            logger.error("Failed to check unmatched KEV candidates: %s", exc, exc_info=True)

        # 到達可能性の判定失敗はクロール全体を失敗させない（"unknown" のまま据え置く）
        try:
            apply_reachability(records, settings.GITHUB_TOKEN)
        except Exception as exc:
            logger.error("Failed to compute reachability: %s", exc, exc_info=True)

        repository = DependencyFindingRepository(db)
        result = repository.sync(records, keep_repos=collected.failed_repos)
        counters.inserted = result.inserted
        # 例外（受容など）のある検知は、再発しても、通知・Issue 起票の対象にしない（Issue #403）
        self.new_snapshots = drop_excepted(db, KIND_DEPENDENCY, result.new_snapshots)
        counters.deleted = result.resolved

        # Issue クローズ失敗はクロール全体を失敗させない（Issue起票と同じ方針）
        try:
            close_resolved_repo_issues(db, result.resolved_repos)
        except Exception as exc:
            logger.error("Failed to close resolved GitHub issues: %s", exc, exc_info=True)

        # 保持期間超過の削除失敗はクロール全体を失敗させない（KEV/OSV と同様の方針）
        try:
            counters.updated = repository.delete_old_resolved()
        except Exception as exc:
            logger.error("Failed to delete old DEPSCAN records: %s", exc, exc_info=True)

    def after_success(self, counters: CrawlCounters) -> None:
        logger.info(
            "=== DEPSCAN completed: new=%d, resolved=%d, purged=%d, repos=%d ===",
            counters.inserted, counters.deleted, counters.updated, self.repos_scanned,
        )
        notify_dependency_findings(self.new_snapshots)
        file_github_issues(self.new_snapshots)
        # 候補の通知失敗でスキャンの成功を覆さない（管理者への補助的な知らせ）
        try:
            notify_unmatched_kev(self.unmatched_kev)
        except Exception as exc:
            logger.error("Failed to notify unmatched KEV candidates: %s", exc, exc_info=True)

    def result(self, counters: CrawlCounters) -> tuple[int, ...]:
        return counters.inserted, counters.deleted, self.repos_scanned


def fetch_and_scan_dependencies(*, force: bool = False) -> tuple[int, int, int]:
    """DEPSCAN のメインエントリポイント。

    GitHub 上の全対象リポジトリのロックファイルを収集し、OSV API と照合して
    脆弱な依存パッケージを検知する。結果は crawler_logs に記録し、
    新規検知があれば Slack に通知する。APScheduler から毎日呼び出される。

    Args:
        force: True の場合、今日すでに成功実行済みでも強制的に再実行する（Issue #239）

    Returns:
        (new_findings, resolved, repos_scanned) のタプル（スキップ時は (0, 0, 0)）
    """
    logger.info("=== DEPSCAN started ===")
    return _DepscanJob().run(force=force)  # type: ignore[return-value]
