"""イメージの監視（IMAGEWATCH）のジョブ。

全リポジトリの compose ファイルと Dockerfile を読み、使用中より新しい版にセキュリティ修正があるかを
調べて保存する。起票と通知は、運用中のリポジトリだけ（運用を止めたものは、一覧で見られるだけにする）。
毎日 APScheduler から呼ばれる（`app.jobs.scheduler_jobs`）。
"""
import logging
from typing import Any

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.db_utils import now_utc
from app.core.github.accounts import list_target_repos
from app.core.github.repo import GitHubRepo
from app.core.github.repo_ref import RepoRef
from app.core.runner.crawler_runner import CrawlCounters, CrawlJob
from app.core.types import CrawlerType
from app.posture.image_watch.assessor import ImageAssessor
from app.posture.image_watch.catalog import IMAGE_CATALOG
from app.posture.image_watch.issue_management import ImageIssueReporter
from app.posture.image_watch.notifier import ImageWatchNotifier, RunningImageNotifier
from app.posture.image_watch.repository import RepoImageRepository
from app.posture.image_watch.running import ReportTargets, RunningComparison
from app.posture.image_watch.scanner import ImageScanError, RepoImageScanner

logger = logging.getLogger(__name__)


class ImageWatchIncompleteError(Exception):
    """一部を調べられなかった（調べられた分の保存・通知は済んでいる）。"""


class ImageWatchJob(CrawlJob):
    """IMAGEWATCH の 1 回分の実行。

    `CrawlCounters` へのマッピング: inserted=検出したイメージの件数、updated=要更新の件数。
    """

    crawler_type = CrawlerType.IMAGEWATCH

    def execute(self, db: Session, counters: CrawlCounters) -> None:
        repository = RepoImageRepository(db)
        # 更新で行が消える前に控える
        with_issue = repository.repos_with_issue(operating="active")

        assessor = ImageAssessor(IMAGE_CATALOG, settings.GITHUB_TOKEN)
        failures: list[str] = []
        for repo_info in list_target_repos(settings.GITHUB_TOKEN):
            try:
                self._update_repo(repository, assessor, repo_info)
            except ImageScanError as exc:
                logger.error("IMAGEWATCH: failed to scan: %s", exc)
                failures.append(str(exc))

        rows = repository.all()
        counters.inserted = len(rows)
        counters.updated = sum(row.is_outdated for row in rows)
        try:
            self._compare_running(db, repository)
        except (SQLAlchemyError, ValueError) as exc:
            # 稼働中の照合に失敗しても、ほかの起票・通知は行う
            db.rollback()
            logger.exception("IMAGEWATCH: failed to compare running images")
            failures.append(f"稼働中の照合: {type(exc).__name__}")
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
        images = RepoImageScanner(repo, RepoRef.from_api(repo_info).default_branch).scan()
        repository.replace(full_name, [(i, assessor.assess(i.reference)) for i in images])

    @staticmethod
    def _compare_running(db: Session, repository: RepoImageRepository) -> None:
        """サーバーが報告した稼働中のイメージと、読み直した宣言を比べて保存する。"""
        comparison = RunningComparison(
            ReportTargets.from_settings(), repository.reports(), now_utc(),
        )
        comparison.apply(repository.all())
        db.commit()

    @staticmethod
    def _report(db: Session, repository: RepoImageRepository, with_issue: set[str]) -> None:
        """起票・クローズ・通知。結果は、それぞれすぐに保存する（後の失敗で記録を失わないため）。

        運用を止めたリポジトリには何もしない（再開した後の実行で知らせる）。
        """
        rows = repository.all(operating="active")
        reporter = ImageIssueReporter()
        reporter.file(rows)
        db.commit()
        reporter.close_resolved(db, with_issue)
        ImageWatchNotifier(rows).send()
        RunningImageNotifier(rows).send()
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
