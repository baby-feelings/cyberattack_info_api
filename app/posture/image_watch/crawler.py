"""イメージの監視（IMAGEWATCH）のジョブ。

運用中の全リポジトリの compose ファイルを読み、使用中より新しい版にセキュリティ修正があるかを
調べて、保存・起票・通知する。毎日 APScheduler から呼ばれる（`app.jobs.scheduler_jobs`）。
"""
import logging
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.findings.operating_status import inactive_repo_names
from app.core.github.accounts import list_target_repos
from app.core.github.repo import GitHubRepo
from app.core.runner.crawler_runner import CrawlCounters, CrawlJob
from app.posture.image_watch.assessor import ImageAssessor
from app.posture.image_watch.catalog import IMAGE_CATALOG
from app.posture.image_watch.issue_management import ImageIssueReporter
from app.posture.image_watch.notifier import ImageWatchNotifier
from app.posture.image_watch.repository import RepoImageRepository
from app.posture.image_watch.scanner import ImageScanError, RepoImageScanner

logger = logging.getLogger(__name__)


class ImageWatchIncompleteError(Exception):
    """一部を調べられなかった（調べられた分の保存・通知は済んでいる）。"""


class ImageWatchJob(CrawlJob):
    """IMAGEWATCH の 1 回分の実行。

    `CrawlCounters` へのマッピング: inserted=検出したイメージの件数、updated=要更新の件数。
    """

    crawler_type = "IMAGEWATCH"

    def execute(self, db: Session, counters: CrawlCounters) -> None:
        repository = RepoImageRepository(db)
        inactive = inactive_repo_names()
        repository.delete_repos(inactive)
        with_issue = repository.repos_with_issue()  # 更新で行が消える前に控える

        assessor = ImageAssessor(IMAGE_CATALOG, settings.GITHUB_TOKEN)
        failures: list[str] = []
        for repo_info in list_target_repos(settings.GITHUB_TOKEN):
            if repo_info["full_name"].lower() in inactive:
                continue
            try:
                self._update_repo(repository, assessor, repo_info)
            except ImageScanError as exc:
                logger.error("IMAGEWATCH: failed to scan: %s", exc)
                failures.append(str(exc))

        rows = repository.all()
        counters.inserted = len(rows)
        counters.updated = sum(row.is_outdated for row in rows)
        self._report(db, repository, with_issue)

        failures.extend(assessor.failures)
        if failures:
            raise ImageWatchIncompleteError("一部を確認できませんでした: " + " / ".join(failures))

    @staticmethod
    def _update_repo(
        repository: RepoImageRepository, assessor: ImageAssessor, repo_info: dict[str, Any],
    ) -> None:
        full_name = repo_info["full_name"]
        repo = GitHubRepo.from_full_name(full_name, settings.GITHUB_TOKEN)
        images = RepoImageScanner(repo, repo_info.get("default_branch") or "main").scan()
        repository.replace(full_name, [(i, assessor.assess(i.reference)) for i in images])

    @staticmethod
    def _report(db: Session, repository: RepoImageRepository, with_issue: set[str]) -> None:
        """起票・クローズ・通知。結果は、それぞれすぐに保存する（後の失敗で記録を失わないため）。"""
        rows = repository.all()
        reporter = ImageIssueReporter()
        reporter.file(rows)
        db.commit()
        reporter.close_resolved(db, with_issue)
        ImageWatchNotifier(rows).send()
        db.commit()

    def after_success(self, counters: CrawlCounters) -> None:
        # 毎日の成功は Slack へ流さない（変化があったときだけ、`_report` が知らせる）
        logger.info(
            "=== IMAGEWATCH completed: images=%d, outdated=%d ===",
            counters.inserted, counters.updated,
        )


def fetch_and_watch_images(*, force: bool = False) -> tuple[int, ...]:
    """IMAGEWATCH のエントリポイント。

    Args:
        force: True なら、直近に成功していても実行する
    """
    logger.info("=== IMAGEWATCH started ===")
    return ImageWatchJob().run(force=force)
