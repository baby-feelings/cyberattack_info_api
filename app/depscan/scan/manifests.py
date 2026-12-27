"""全対象リポジトリからのロックファイルの収集とパース（DEPSCAN）。"""
import logging
from dataclasses import dataclass, field

import httpx

from app.core.github.accounts import list_target_repos
from app.core.github.repo import GitHubRepo
from app.core.github.repo_ref import RepoRef
from app.core.github.visibility import RepoVisibility
from app.core.manifest_parsers import ManifestParseError, find_manifests, parse_manifest

logger = logging.getLogger(__name__)

# (ecosystem, package_name, version) キー型のエイリアス
DepKey = tuple[str, str, str]


@dataclass
class CollectedDependencies:
    """全対象リポジトリから集めた依存の一覧。"""

    # {(ecosystem, package_name, version): [(repo_full_name, manifest_path), ...]}
    dependencies: dict[DepKey, list[tuple[str, str]]] = field(default_factory=dict)
    # {repo_full_name: "public"/"private"}（Issue #131: 資産コンテキストの repo_visibility 用）
    visibility: dict[str, str] = field(default_factory=dict)
    # 読めなかったリポジトリ。前回の結果を残すため、今回の依存には含めない
    failed_repos: set[str] = field(default_factory=set)

    @property
    def scanned_repos(self) -> set[str]:
        """最後まで読めたリポジトリ。"""
        return set(self.visibility) - self.failed_repos


def discover_manifests(repo: GitHubRepo, default_branch: str) -> dict[str, str]:
    """リポジトリ内の対応ロックファイル（サブディレクトリ含む）を `{パス: 形式}` で返す。"""
    return find_manifests(repo.tree(default_branch, require_complete=True))


def _read_repo(repo: GitHubRepo, default_branch: str) -> list[tuple[DepKey, str]]:
    """1 リポジトリの依存を `[(キー, ファイルのパス)]` で返す。1 つでも読めなければ例外。"""
    manifests = discover_manifests(repo, default_branch)
    if manifests:
        logger.info(
            "DEPSCAN: %s: %d manifest(s) found: %s",
            repo.full_name, len(manifests), list(manifests),
        )
    found: list[tuple[DepKey, str]] = []
    for path, kind in manifests.items():
        content = repo.file_content(path)
        try:
            refs = parse_manifest(kind, content)
        except ManifestParseError as exc:
            raise ManifestParseError(f"{path}: {exc}") from exc
        found.extend(((ref.ecosystem, ref.name, ref.version), path) for ref in refs)
    return found


def collect_dependencies(token: str) -> CollectedDependencies:
    """全対象リポジトリからロックファイルを収集・パースする。"""
    collected = CollectedDependencies()
    repos = list_target_repos(token)
    logger.info("DEPSCAN: %d target repos to scan", len(repos))

    for i, repo_info in enumerate(repos, start=1):
        full_name = repo_info["full_name"]
        collected.visibility[full_name] = RepoVisibility.of(repo_info)
        repo = GitHubRepo.from_full_name(full_name, token)
        logger.info("DEPSCAN: [%d/%d] scanning %s", i, len(repos), full_name)

        try:
            found = _read_repo(repo, RepoRef.from_api(repo_info).default_branch)
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("DEPSCAN: failed to read %s: %s", full_name, exc)
            collected.failed_repos.add(full_name)
            continue
        for key, path in found:
            collected.dependencies.setdefault(key, []).append((full_name, path))

    logger.info(
        "DEPSCAN: repo scan complete, %d unique dependencies found", len(collected.dependencies),
    )
    return collected
