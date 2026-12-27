"""リポジトリの設定の監査（REPOAUDIT）のジョブの組み立て（Issue #398）。

全対象リポジトリの設定を点検し、スコアと各項目の判定、前回からの変化（デプロイキー・Webhook・共同編集者）を
保存する。変化があったときは、管理者に Slack で知らせる。毎日 APScheduler から呼ばれる。
"""
import logging
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.db_utils import now_utc
from app.core.github.accounts import list_target_repos
from app.core.github.repo import GitHubRepo
from app.core.github.repo_ref import RepoRef
from app.core.runner.crawler_runner import CrawlCounters, CrawlJob
from app.core.types import CrawlerType
from app.posture.repo_audit import checks as audit_checks
from app.posture.repo_audit.collector import collect, snapshot_of
from app.posture.repo_audit.models import RepoAudit
from app.posture.repo_audit.notifier import RepoAuditChangeNotifier

logger = logging.getLogger(__name__)


class RepoAuditError(Exception):
    """対象のリポジトリを1件も点検できなかったことを表す例外（権限・GitHub の障害など）。

    0件の「成功」として記録すると、点検が止まっていても異常に気づけないため、
    例外にして run_crawler に error の記録と Slack 通知をさせる。
    """


def audit_repo(db: Session, repo_info: dict[str, Any]) -> list[dict[str, str]]:
    """1リポジトリを点検して保存する。前回からの変化を返す（取得に失敗したら、保存せず例外）。"""
    full_name = repo_info["full_name"]
    repo = GitHubRepo.from_full_name(full_name, settings.GITHUB_TOKEN)
    raw = collect(repo, RepoRef.from_api(repo_info).default_branch)
    results = audit_checks.evaluate(raw)
    row = db.query(RepoAudit).filter_by(repo_full_name=full_name).first()
    previous = row.snapshot if row else None
    # 今回取れなかった種類は、前回の内容を残す（None で上書きすると、次回、その間の変化を見逃す）
    snapshot = audit_checks.merge_snapshots(previous, snapshot_of(raw))
    changes = audit_checks.diff_snapshot(previous, snapshot)
    if row is None:
        row = RepoAudit(repo_full_name=full_name)
        db.add(row)
    row.score = audit_checks.score(results)
    row.checks = audit_checks.to_dicts(results)
    row.snapshot = snapshot
    row.changes = changes
    row.audited_at = now_utc()
    db.commit()
    return changes


class _RepoAuditJob(CrawlJob):
    """REPOAUDIT の1回分の実行。

    `CrawlCounters` へのマッピング: inserted=点検したリポジトリ数、
    updated=設定に不備（ng）があるリポジトリ数、deleted=変化（追加・削除）の件数。
    """

    crawler_type = CrawlerType.REPOAUDIT

    def __init__(self) -> None:
        self.changes: dict[str, list[dict[str, str]]] = {}

    def execute(self, db: Session, counters: CrawlCounters) -> None:
        targets = list_target_repos(settings.GITHUB_TOKEN)
        failed: list[str] = []
        for repo_info in targets:
            # 1リポジトリの失敗で、他のリポジトリの点検を止めない
            try:
                changes = audit_repo(db, repo_info)
            except httpx.HTTPError as exc:
                logger.warning("REPOAUDIT: %s failed: %s", repo_info["full_name"], exc)
                failed.append(repo_info["full_name"])
                continue
            counters.inserted += 1
            if changes:
                self.changes[repo_info["full_name"]] = changes
                counters.deleted += len(changes)
        counters.updated = sum(
            1 for row in db.query(RepoAudit)
            if any(c["status"] == audit_checks.NG for c in row.checks)
        )
        # 1件も点検できなかったときは、成功にしない（一部の失敗は、上の警告ログにとどめる）
        if targets and counters.inserted == 0:
            raise RepoAuditError(
                f"対象の {len(targets)} リポジトリを、1件も点検できませんでした（例: {failed[0]}）"
            )

    def after_success(self, counters: CrawlCounters) -> None:
        logger.info(
            "=== REPOAUDIT completed: repos=%d, with_issues=%d, changes=%d ===",
            counters.inserted, counters.updated, counters.deleted,
        )
        # 変化（新しいデプロイキー・Webhook・共同編集者など）は、乗っ取りの兆候にもなるため
        # 知らせる。
        # 通知の失敗で、監査を失敗にしない
        try:
            RepoAuditChangeNotifier(self.changes).send()
        except Exception as exc:
            logger.error("REPOAUDIT: failed to notify: %s", exc, exc_info=True)

    def result(self, counters: CrawlCounters) -> tuple[int, ...]:
        return counters.inserted, counters.deleted, counters.updated


def fetch_and_audit_repos(*, force: bool = False) -> tuple[int, int, int]:
    """REPOAUDIT のメインエントリポイント。APScheduler から毎日呼び出される。

    Returns:
        (repos, changes, with_issues) のタプル（スキップ時は (0, 0, 0)）
    """
    logger.info("=== REPOAUDIT started ===")
    return _RepoAuditJob().run(force=force)  # type: ignore[return-value]
