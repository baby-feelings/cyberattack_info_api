"""DEPSCAN が読むファイルの範囲と、読めなかったリポジトリの扱いのテスト。"""
from datetime import UTC, datetime
from unittest.mock import patch

import httpx

from app.core.manifest_parsers import find_manifests, parse_manifest
from app.depscan.models import DependencyFinding
from app.depscan.repository import DependencyFindingRepository
from app.depscan.scan.manifests import collect_dependencies

_REPO = "app.core.github.repo.GitHubRepo"
_MANIFESTS = "app.depscan.scan.manifests"


class TestFindManifests:
    def test_reads_requirements_variants(self):
        paths = ["a/requirements-dev.txt", "requirements_test.txt", "requirements.txt"]
        assert find_manifests(paths) == dict.fromkeys(paths, "requirements.txt")

    def test_reads_pip_compile_output_next_to_its_source(self):
        paths = ["semgrep-cli.in", "semgrep-cli.txt", "notes.txt", "requirements-dev.in"]
        assert find_manifests(paths) == {"semgrep-cli.txt": "requirements.txt"}

    def test_parses_variant_by_name(self):
        refs = parse_manifest("requirements-dev.txt", "pytest==9.1.1\n")
        assert [(r.name, r.version) for r in refs] == [("pytest", "9.1.1")]


class TestCollectFailures:
    def _collect(self, tree, content):
        repos = [{"full_name": "u/ok"}, {"full_name": "u/broken"}]
        with patch(f"{_MANIFESTS}.list_target_repos", return_value=repos), \
             patch(f"{_REPO}.tree", autospec=True, side_effect=tree), \
             patch(f"{_REPO}.file_content", autospec=True, side_effect=content):
            return collect_dependencies("token")

    def test_tree_failure_marks_the_repo_as_failed(self):
        def tree(repo, branch):
            if repo.full_name == "u/broken":
                raise httpx.ConnectError("down")
            return ["requirements.txt"]

        result = self._collect(tree, lambda repo, path: "fastapi==1.0\n")

        assert result.failed_repos == {"u/broken"}
        assert result.scanned_repos == {"u/ok"}

    def test_one_unreadable_file_drops_the_whole_repo(self):
        def content(repo, path):
            if repo.full_name == "u/broken" and path == "b/requirements.txt":
                raise httpx.ConnectError("down")
            return "fastapi==1.0\n"

        result = self._collect(lambda repo, branch: ["requirements.txt", "b/requirements.txt"],
                               content)

        assert result.failed_repos == {"u/broken"}
        locations = result.dependencies[("PyPI", "fastapi", "1.0")]
        assert {repo for repo, _ in locations} == {"u/ok"}


class TestResolveKeepsFailedRepos:
    def test_open_findings_of_failed_repos_stay_open(self, db_session):
        for repo in ("u/ok", "u/broken"):
            db_session.add(DependencyFinding(
                repo_full_name=repo, manifest_path="requirements.txt", ecosystem="PyPI",
                package_name="p", installed_version="1", osv_id="GHSA-x",
                summary="s", detected_at=datetime.now(UTC),
            ))
        db_session.commit()

        result = DependencyFindingRepository(db_session).sync([], keep_repos={"u/broken"})

        assert result.resolved_repos == {"u/ok"}
