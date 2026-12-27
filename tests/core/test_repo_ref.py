"""RepoRef（リポジトリの名前と既定ブランチ）のテスト。"""
import pytest

from app.core.github.repo_ref import FALLBACK_BRANCH, RepoRef


def test_uses_default_branch_of_repository():
    ref = RepoRef.from_api({"full_name": "o/r", "default_branch": "develop"})

    assert (ref.full_name, ref.default_branch) == ("o/r", "develop")


@pytest.mark.parametrize("extra", [{}, {"default_branch": None}, {"default_branch": ""}])
def test_falls_back_when_branch_is_missing(extra):
    assert RepoRef.from_api({"full_name": "o/r", **extra}).default_branch == FALLBACK_BRANCH
