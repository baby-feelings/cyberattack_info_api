"""自アプリのコード脆弱性スキャナー（CODESCAN）の走査の組み立て。

GitHub 上の自作アプリ全リポジトリのソースコードを tarball で取得し、Semgrep
（`p/security-audit` + `p/secrets`）と gitleaks（Issue #219）で静的解析する。DEPSCAN
（依存ライブラリの既知脆弱性）とは異なる検知種別として、自アプリのコード自体に潜む脆弱性パターン（SQLi・ハードコード認証情報・XSS等）を検知する。

このモジュールは「どのリポジトリを、どの順で検査するか」の組み立てだけを担う。役割ごとの実装は次にある。

- `archive.RepoArchive`: tarball の安全な展開と一時ディレクトリの管理
- `scanners.Scanner`（`SemgrepScanner` / `GitleaksScanner`）: ツールの実行と出力のレコード化
- `repository.CodeFindingRepository`: 検知結果の永続化（Upsert・解決済み化・保持期間超過の削除）

対象リポジトリ一覧は DEPSCAN と同じ（`GITHUB_USERNAME` 配下、fork・archived 除外）ため
`app.core.github.accounts.list_target_repos` を共有する。オーケストレーションは KEV/OSV と同じ
`app.core.runner.crawler_runner.run_crawler`（Template Method）+ `CrawlCounters` を使う。
APScheduler から毎日呼び出される。
"""
import json
import logging
import subprocess
import tarfile
from collections.abc import Sequence
from http import HTTPStatus
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.codescan.archive import RepoArchive
from app.codescan.issue_management import CODESCAN_ISSUES
from app.codescan.notifier import notify_code_findings
from app.codescan.repository import CodeFindingRepository
from app.codescan.scanners import Scanner, default_scanners
from app.core.config import settings
from app.core.github.accounts import list_target_repos
from app.core.github.repo import GitHubRepo
from app.core.github.repo_ref import RepoRef
from app.core.runner.crawler_runner import CrawlCounters, CrawlJob
from app.core.types import CrawlerType
from app.posture.finding_exceptions.matching import drop_excepted
from app.posture.finding_exceptions.models import KIND_CODE

logger = logging.getLogger(__name__)

# 1リポジトリの検査で起こりうる失敗（API 失敗・ツールのタイムアウト・展開失敗・出力の解析失敗）。
# 呼び出し側はこれらをリポジトリ単位で捕捉し、他のリポジトリの検査は続ける
SCAN_ERRORS: tuple[type[BaseException], ...] = (
    httpx.HTTPError, subprocess.TimeoutExpired, tarfile.TarError, json.JSONDecodeError, OSError,
)


class ScanRecords(list[dict[str, Any]]):
    """1リポジトリの検査結果（レコードのリスト）。失敗したツールの名前（`failed_tools`）も持つ。

    失敗したツールの検知は、「検知されなくなった」のではなく「検査できなかった」ため、解決済みにも、
    Issue のクローズの判断にも使ってはならない。リストのまま渡せるので、受け取る側は、
    `getattr(records, "failed_tools", frozenset())` で読む（テスト等の素のリストでも動く）。
    """

    failed_tools: frozenset[str] = frozenset()


def failed_tools_of(records: Sequence[dict[str, Any]]) -> frozenset[str]:
    """検査結果から、失敗したツールを取り出す（素のリストなら、無し）。"""
    return getattr(records, "failed_tools", frozenset())


def scan_repo(
    full_name: str, branch: str, token: str, scanners: Sequence[Scanner] | None = None,
) -> ScanRecords:
    """1リポジトリを tarball 取得 → 展開 → 各スキャナーで検査 → レコード化する。

    一時ディレクトリは検査完了後（例外発生時を含む）に確実に削除される。スキャナーは互いに独立して
    例外を捕捉し、どれかが失敗・タイムアウトしても他の結果は活かす（1つの try/except で全部を
    囲むと、片方の障害で全ツールの検知結果を丸ごと失ってしまうため）。tarball 取得・展開の失敗は
    リポジトリ単位の障害として、呼び出し元（`SCAN_ERRORS` を捕捉する側）に伝播させる。
    """
    scanners = default_scanners() if scanners is None else scanners
    repo = GitHubRepo.from_full_name(full_name, token)
    try:
        tarball_bytes = repo.tarball(branch)
    except httpx.HTTPStatusError as exc:
        # コミットの無いリポジトリには、調べる中身が無い（失敗にしない）
        if exc.response.status_code == HTTPStatus.NOT_FOUND and repo.is_empty():
            return ScanRecords()
        raise

    records = ScanRecords()
    failed: set[str] = set()
    with RepoArchive(tarball_bytes) as repo_root:
        for scanner in scanners:
            try:
                records.extend(scanner.scan(full_name, repo_root))
            except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
                failed.add(scanner.name)
                logger.warning(
                    "CODESCAN: %s failed for %s, skipping %s results: %s",
                    scanner.name, full_name, scanner.name, exc,
                )
    records.failed_tools = frozenset(failed)
    return records


def _run_codescan_body(
    db: Session, counters: CrawlCounters, new_snapshots: list[dict[str, Any]] | None = None,
) -> None:
    """CODESCAN 本体処理（`run_crawler` へ渡す body 関数）。

    リポジトリ単位で try/except し、1リポジトリの失敗（tarball取得失敗・Semgrepタイムアウト・
    JSON解析失敗等）が CODESCAN 全体を止めないようにする（DEPSCAN のGitHub API呼び出し失敗時と
    同じper-repoパターン）。

    `CrawlCounters` へのマッピングは DEPSCAN の crawler_logs 記録方針を踏襲する:
    inserted=新規検知件数、deleted=今回解決済みにした件数、updated=保持期間超過の実削除件数。
    """
    repository = CodeFindingRepository(db)
    all_new_snapshots: list[dict[str, Any]] = [] if new_snapshots is None else new_snapshots
    fully_scanned = _scan_target_repos(db, repository, counters, all_new_snapshots)
    _finish_codescan(db, repository, counters, all_new_snapshots, fully_scanned)


def _scan_target_repos(
    db: Session,
    repository: CodeFindingRepository,
    counters: CrawlCounters,
    all_new_snapshots: list[dict[str, Any]],
) -> set[str]:
    """対象のリポジトリを順に調べて、検知を保存する。

    Returns:
        全ツールの検査に成功したリポジトリ（Issue のクローズの判定の対象）
    """
    token = settings.GITHUB_TOKEN
    repos = list_target_repos(token)
    logger.info("CODESCAN: %d target repos to scan", len(repos))
    fully_scanned: set[str] = set()

    for i, repo_info in enumerate(repos, start=1):
        ref = RepoRef.from_api(repo_info)
        full_name = ref.full_name
        logger.info("CODESCAN: [%d/%d] scanning %s", i, len(repos), full_name)

        try:
            records = scan_repo(full_name, ref.default_branch, token)
        except SCAN_ERRORS as exc:
            logger.warning("CODESCAN: failed to scan %s, skipping: %s", full_name, exc)
            counters.skipped.add(full_name)
            continue

        failed_tools = failed_tools_of(records)
        result = repository.sync(full_name, records, failed_tools)
        if failed_tools:
            counters.skipped.add(full_name)
        else:
            fully_scanned.add(full_name)
        counters.inserted += result.inserted
        counters.deleted += result.resolved
        # 例外（受容など）のある検知は、再発しても、通知・Issue 起票の対象にしない（Issue #403）
        all_new_snapshots.extend(drop_excepted(db, KIND_CODE, result.new_snapshots))
    return fully_scanned


def _finish_codescan(
    db: Session,
    repository: CodeFindingRepository,
    counters: CrawlCounters,
    all_new_snapshots: list[dict[str, Any]],
    fully_scanned: set[str],
) -> None:
    """走査のあとの後始末（古い記録の削除・Issue の起票とクローズ）。どれが失敗しても続ける。"""
    # 保持期間超過の削除失敗はクロール全体を失敗させない（DEPSCAN/KEV/OSVと同様の方針）
    try:
        counters.updated = repository.delete_old_resolved()
    except Exception as exc:
        logger.error("CODESCAN: failed to delete old records: %s", exc, exc_info=True)

    # Issue起票失敗はクロール全体を失敗させない（DEPSCANと同じ方針）
    try:
        CODESCAN_ISSUES.file_issues(all_new_snapshots)
    except Exception as exc:
        logger.error("CODESCAN: failed to file GitHub issues: %s", exc, exc_info=True)

    # 対応が必要な検知が0件になったリポジトリの Issue をクローズする（起票のあとに判定する）
    try:
        CODESCAN_ISSUES.close_resolved(db, fully_scanned)
    except Exception as exc:
        logger.error("CODESCAN: failed to close resolved GitHub issues: %s", exc, exc_info=True)


class _CodescanJob(CrawlJob):
    """CODESCAN のクロール。成功後は、件数ではなく、新規検知のリポジトリ別の概要を通知する。"""

    crawler_type = CrawlerType.CODESCAN

    def __init__(self) -> None:
        self.new_snapshots: list[dict[str, Any]] = []

    def execute(self, db: Session, counters: CrawlCounters) -> None:
        _run_codescan_body(db, counters, self.new_snapshots)

    def after_success(self, counters: CrawlCounters) -> None:
        notify_code_findings(self.new_snapshots)


def fetch_and_scan_code(*, force: bool = False) -> tuple[int, int, int]:
    """CODESCAN のメインエントリポイント。

    GitHub 上の全対象リポジトリのソースコードを Semgrep で静的解析し、自アプリの
    コード自体に潜む脆弱性を検知する。結果は crawler_logs に記録し、新規検知が
    あれば Slack に通知する（`CrawlJob` 経由。リポジトリ別の概要）。
    APScheduler から毎日呼び出される。

    Args:
        force: True の場合、今日すでに成功実行済みでも強制的に再実行する（Issue #239）

    Returns:
        (inserted, updated, deleted) のタプル
        （inserted=新規検知件数, updated=保持期間超過の削除件数,
        deleted=今回解決済みにした件数）
    """
    logger.info("=== CODESCAN started ===")
    inserted, updated, deleted = _CodescanJob().run(force=force)
    logger.info(
        "=== CODESCAN completed: inserted=%d, updated=%d, deleted=%d ===",
        inserted, updated, deleted,
    )
    return inserted, updated, deleted
