"""app.core.github.visibility のテスト。"""
import pytest

from app.core.github.visibility import RepoVisibility


@pytest.mark.parametrize(("repo_info", "expected"), [
    ({"private": True}, "private"),
    ({"private": False}, "public"),
    ({}, "public"),
])
def test_derives_the_stored_value_from_the_github_response(repo_info, expected):
    assert RepoVisibility.of(repo_info) == expected
