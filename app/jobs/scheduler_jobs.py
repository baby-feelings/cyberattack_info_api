"""APScheduler に登録する定期ジョブの定義と登録処理。

`app/main.py` の `_register_scheduled_jobs` が 8 本のジョブを `add_job` で個別に並べていたものを、
「ジョブ定義（`ScheduledJob`）」と「登録ループ（`register_jobs`）」に分ける。`main.py` は
ルーター include・lifespan のみに専念する方針のため、スケジュール定義はここへ移す。

ジョブを足すときは `build_scheduled_jobs` の一覧に `ScheduledJob` を1行足すだけでよい
（実行時刻は `settings.*_CRON_*` から読む。依存する前段ジョブの後ろに並べる）。
"""
import logging
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from typing import Any

from apscheduler.schedulers.background import BackgroundScheduler

from app.codescan.crawler import fetch_and_scan_code
from app.core.config import settings
from app.core.types import CrawlerType
from app.depscan.scan.crawler import fetch_and_scan_dependencies
from app.depsops.runner import run_dependabot_ops
from app.jobs.db_backup.job import run_db_backup
from app.jobs.repo_cleanup import run_repo_cleanup
from app.jobs.secret_expiry import run_secret_expiry_notice
from app.jobs.user_crawl_runner import run_user_crawls_for_all_accounts
from app.kev.crawler import fetch_and_store_kev
from app.mcp_server.mcp_token_expiry import run_mcp_token_expiry_notices
from app.mcp_server.oauth.cleanup import run_oauth_cleanup
from app.osv.crawler import fetch_and_store_osv
from app.posture.access_probe.scanner import scan_access_log
from app.posture.commit_watch.crawler import fetch_and_watch_commits
from app.posture.external_monitor.crawler import fetch_and_monitor_sites
from app.posture.finding_exceptions.lifecycle import run_exception_lifecycle
from app.posture.github_alerts.crawler import fetch_and_store_github_alerts
from app.posture.image_watch.crawler import fetch_and_watch_images
from app.posture.project_sync.crawler import sync_project_items
from app.posture.repo_audit.crawler import fetch_and_audit_repos
from app.posture.sla.digest import run_sla_digest
from app.runtimes.crawler import fetch_and_scan_runtimes

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ScheduledJob:
    """毎日1回の cron ジョブ（UTC の時・分で実行する）。"""

    job_id: str
    label: str
    func: Callable[..., Any]
    # 時。複数なら "3,9,15,21" のようにカンマ区切り（アクセスログの集計だけ）
    hour: int | str
    minute: int = 0
    # 曜日（"mon" など）。None なら毎日。週次ジョブだけ指定する
    day_of_week: str | None = None
    # True なら、直近に成功していても必ず実行する（force=True で呼ぶ）。
    # 重複を飛ばす処理（CrawlJob）を持つ収集ジョブに付ける。
    # 遅れて動いた補完 cron の直後でも、毎日 0 時の定期実行を飛ばさないため
    force: bool = False


def _collection_jobs() -> list[ScheduledJob]:
    """脆弱性・依存・言語の情報を集めるジョブ（KEV/OSV → DEPSCAN → CODESCAN → …）。"""
    return [
        # CISA KEV クローラー: 毎日 UTC 15:00（JST 0:00）
        ScheduledJob(
            "cisa_kev_crawler", CrawlerType.KEV, fetch_and_store_kev,
            settings.CRON_HOUR_UTC, settings.CRON_MINUTE_UTC,
            force=True,
        ),
        ScheduledJob(
            "osv_crawler", CrawlerType.OSV, fetch_and_store_osv,
            settings.OSV_CRON_HOUR_UTC, settings.OSV_CRON_MINUTE_UTC,
            force=True,
        ),
        # 依存ライブラリ脆弱性スキャナー（DEPSCAN）
        ScheduledJob(
            "depscan_crawler", CrawlerType.DEPSCAN, fetch_and_scan_dependencies,
            settings.DEPSCAN_CRON_HOUR_UTC, settings.DEPSCAN_CRON_MINUTE_UTC,
            force=True,
        ),
        # 自アプリコード脆弱性診断（CODESCAN）: DEPSCAN の後段に配置
        ScheduledJob(
            "codescan_crawler", CrawlerType.CODESCAN, fetch_and_scan_code,
            settings.CODESCAN_CRON_HOUR_UTC, settings.CODESCAN_CRON_MINUTE_UTC,
            force=True,
        ),
        # 言語・実行環境のバージョン監視（RUNTIME）: CODESCAN の後段に配置
        ScheduledJob(
            "runtime_crawler", CrawlerType.RUNTIME, fetch_and_scan_runtimes,
            settings.RUNTIME_CRON_HOUR_UTC, settings.RUNTIME_CRON_MINUTE_UTC,
            force=True,
        ),
        # Dependabot PR 自動運用（DEPSOPS）
        ScheduledJob(
            "dependabot_ops", CrawlerType.DEPSOPS, run_dependabot_ops,
            settings.DEPSOPS_CRON_HOUR_UTC, settings.DEPSOPS_CRON_MINUTE_UTC,
            force=True,
        ),
    ]


def _posture_jobs() -> list[ScheduledJob]:
    """各アプリのセキュリティ態勢を調べるジョブ（アラート・設定・外形・コミット・Project・例外）。"""
    return [
        # GitHub のセキュリティアラートの取り込み（Issue #402）
        ScheduledJob(
            "github_alerts", CrawlerType.GHALERT, fetch_and_store_github_alerts,
            settings.GHALERT_CRON_HOUR_UTC, settings.GHALERT_CRON_MINUTE_UTC,
            force=True,
        ),
        # Docker イメージのセキュリティ修正の監視（IMAGEWATCH）
        ScheduledJob(
            "image_watch", CrawlerType.IMAGEWATCH, fetch_and_watch_images,
            settings.IMAGEWATCH_CRON_HOUR_UTC, settings.IMAGEWATCH_CRON_MINUTE_UTC,
            force=True,
        ),
        # リポジトリの設定の監査（Issue #398）
        ScheduledJob(
            "repo_audit", CrawlerType.REPOAUDIT, fetch_and_audit_repos,
            settings.REPOAUDIT_CRON_HOUR_UTC, settings.REPOAUDIT_CRON_MINUTE_UTC,
            force=True,
        ),
        # 公開サイトの外形監視（Issue #401）
        ScheduledJob(
            "site_monitor", CrawlerType.EXTMON, fetch_and_monitor_sites,
            settings.EXTMON_CRON_HOUR_UTC, settings.EXTMON_CRON_MINUTE_UTC,
            force=True,
        ),
        # コミットの監視（Issue #405）
        ScheduledJob(
            "commit_watch", CrawlerType.COMMITWATCH, fetch_and_watch_commits,
            settings.COMMITWATCH_CRON_HOUR_UTC, settings.COMMITWATCH_CRON_MINUTE_UTC,
            force=True,
        ),
        # アクセスログの集計と、探り・急増の通知（Issue #588）: 1 日 4 回（既定）。毎時にしない
        # （毎回 DB に書き、Neon の休止を妨げるため。Issue #741）
        ScheduledJob(
            "access_probe", "ACCESSPROBE", scan_access_log,
            settings.ACCESSPROBE_CRON_HOURS_UTC, settings.ACCESSPROBE_CRON_MINUTE_UTC,
        ),
        # GitHub Projects への Issue・PR の自動追加（PROJSYNC）
        ScheduledJob(
            "project_sync", CrawlerType.PROJSYNC, sync_project_items,
            settings.PROJSYNC_CRON_HOUR_UTC, settings.PROJSYNC_CRON_MINUTE_UTC,
            force=True,
        ),
        # 例外（受容など）の期限切れ・修正版の公開の確認と通知（Issue #403）: DEPSCAN・CODESCAN の後
        ScheduledJob(
            "exception_lifecycle", "EXCEPTION_LIFECYCLE", run_exception_lifecycle,
            settings.EXCEPTION_CRON_HOUR_UTC, settings.EXCEPTION_CRON_MINUTE_UTC,
        ),
    ]


def _housekeeping_jobs() -> list[ScheduledJob]:
    """掃除・登録ユーザー向けの実行・期限の通知・週次のまとめ。"""
    return [
        # 削除済みリポジトリのDEPSCAN/CODESCAN/DEPSOPSデータ削除（Issue #228）: DEPSOPSの後段
        ScheduledJob(
            "repo_cleanup", "REPO_CLEANUP", run_repo_cleanup,
            settings.REPO_CLEANUP_CRON_HOUR_UTC, settings.REPO_CLEANUP_CRON_MINUTE_UTC,
        ),
        # 登録済みユーザー（GITHUB_USERNAME以外）向けDEPSCAN/CODESCAN/DEPSOPS（Issue #227）:
        # 削除済みリポジトリの掃除の後段に配置
        ScheduledJob(
            "user_crawl", "USER_CRAWL", run_user_crawls_for_all_accounts,
            settings.USER_CRAWL_CRON_HOUR_UTC, settings.USER_CRAWL_CRON_MINUTE_UTC,
        ),
        # MCPトークンの期限前通知（Slack）: 登録ユーザー向けクロールの後段に配置
        ScheduledJob(
            "mcp_token_expiry_notice", "MCP_EXPIRY_NOTICE", run_mcp_token_expiry_notices,
            settings.MCP_EXPIRY_NOTICE_CRON_HOUR_UTC, settings.MCP_EXPIRY_NOTICE_CRON_MINUTE_UTC,
        ),
        # 使われない OAuth 接続・登録の自動整理: 期限前通知の後段に配置
        ScheduledJob(
            "oauth_cleanup", "OAUTH_CLEANUP", run_oauth_cleanup,
            settings.OAUTH_CLEANUP_CRON_HOUR_UTC, settings.OAUTH_CLEANUP_CRON_MINUTE_UTC,
        ),
        # 本アプリ自身の鍵の更新期限の通知と、監査ログの掃除（Issue #406）
        ScheduledJob(
            "secret_expiry", "SECRET_EXPIRY", run_secret_expiry_notice,
            settings.SECRET_EXPIRY_CRON_HOUR_UTC, settings.SECRET_EXPIRY_CRON_MINUTE_UTC,
        ),
        # 脆弱性への対応状況（期限超過・MTTR）の週次のまとめ（Issue #404）: 毎週月曜。
        # 前日までの DEPSCAN の結果を集計するため、毎日のジョブとは別の時刻に置く
        ScheduledJob(
            "sla_digest", "SLA_DIGEST", run_sla_digest,
            settings.SLA_DIGEST_CRON_HOUR_UTC, settings.SLA_DIGEST_CRON_MINUTE_UTC,
            day_of_week=settings.SLA_DIGEST_DAY_OF_WEEK,
        ),
    ]


def _backup_jobs() -> list[ScheduledJob]:
    """DB のバックアップ。送信先が未設定の環境（開発など）では、登録しない（Issue #787）。"""
    if not settings.DB_BACKUP_UPLOAD_URL.get_secret_value():
        logger.info("DB backup is disabled (DB_BACKUP_UPLOAD_URL is not set)")
        return []
    return [
        ScheduledJob(
            "db_backup", CrawlerType.DBBACKUP, run_db_backup,
            settings.DB_BACKUP_CRON_HOUR_UTC, settings.DB_BACKUP_CRON_MINUTE_UTC,
            force=True,
        ),
    ]


def build_scheduled_jobs() -> list[ScheduledJob]:
    """登録するジョブの一覧（実行順の目安: KEV/OSV → DEPSCAN → CODESCAN → DEPSOPS →
    削除済みリポジトリの掃除 → 登録ユーザー向け）。"""
    return [*_collection_jobs(), *_posture_jobs(), *_housekeeping_jobs(), *_backup_jobs()]


def register_jobs(job_scheduler: BackgroundScheduler, jobs: list[ScheduledJob]) -> None:
    """ジョブを cron トリガーで登録し、スケジューラを起動する。"""
    for job in jobs:
        job_scheduler.add_job(
            partial(job.func, force=True) if job.force else job.func,
            trigger="cron",
            hour=job.hour,
            minute=job.minute,
            day_of_week=job.day_of_week,
            id=job.job_id,
            replace_existing=True,
        )
    job_scheduler.start()
    logger.info(
        "Scheduler started: %s",
        " / ".join(
            f"{job.label} UTC {str(job.hour).zfill(2)}:{job.minute:02d}"
            + (f" ({job.day_of_week})" if job.day_of_week else "")
            for job in jobs
        ),
    )
