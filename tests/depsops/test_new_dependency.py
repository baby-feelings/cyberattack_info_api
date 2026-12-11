"""Dependabot PR が加える新規パッケージの判定（Issue #656）のテスト。

悪意あるパッケージは、間接依存として紛れ込む。版の更新だけの PR は自動マージの対象のままにし、
「前には無く、後にある」パッケージ名を含む PR だけを、人の確認に回す。
"""
import os

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")

from unittest.mock import patch  # noqa: E402

from app.core.github.repo import GitHubRepo  # noqa: E402
from app.depsops.new_dependency import added_packages, find_added_packages  # noqa: E402


def test_version_bump_only_adds_no_package():
    """既存パッケージの版を上げるだけなら、新規パッケージはない。"""
    before = "requests==2.31.0\n"
    after = "requests==2.32.0\n"
    assert added_packages("requirements.txt", before, after) == []


def test_new_package_is_reported_with_ecosystem():
    """前に無いパッケージが加わったら、`エコシステム/名前` で返す。"""
    before = "requests==2.31.0\n"
    after = "requests==2.32.0\nevil-helper==0.0.1\n"
    assert added_packages("requirements.txt", before, after) == ["PyPI/evil-helper"]


def test_removed_package_is_not_reported():
    """依存が減っただけなら、新規ではない。"""
    before = "requests==2.31.0\nold-lib==1.0\n"
    after = "requests==2.32.0\n"
    assert added_packages("requirements.txt", before, after) == []


def test_new_lockfile_reports_every_package():
    """ロックファイルが新しく作られた（前が空）なら、すべてが新規。"""
    assert added_packages("requirements.txt", "", "b==1\na==2\n") == ["PyPI/a", "PyPI/b"]


def test_unsupported_filename_reports_nothing():
    """パーサーのないファイル名は、何も返さない（判定の対象外）。"""
    assert added_packages("README.md", "", "anything\n") == []


_DETAIL = {"base": {"sha": "BASE"}, "head": {"sha": "HEAD"}}


def _fake_file_text(files):
    """(パス, コミット) → 本文 の辞書から、取得関数の代わりを作る。無ければ空文字列。"""
    return lambda repo, path, ref: files.get((path, ref), "")


def test_find_added_packages_compares_base_and_head_of_lockfiles():
    """PR の前後（base と head）のロックファイルを比べ、加わったものを返す。"""
    files = {
        ("requirements.txt", "BASE"): "a==1\n",
        ("requirements.txt", "HEAD"): "a==2\nevil==0.1\n",
    }
    with patch("app.depsops.new_dependency.list_pull_request_files",
               return_value=["requirements.txt", "src/app.py"]), \
         patch("app.depsops.new_dependency.file_text_at", side_effect=_fake_file_text(files)):
        result = find_added_packages(GitHubRepo("u", "r", "t"), 5, _DETAIL)
    assert result == ["PyPI/evil"]


def test_find_added_packages_ignores_non_lockfiles():
    """ロックファイル以外の変更は、本文を取りに行かない。"""
    with patch("app.depsops.new_dependency.list_pull_request_files", return_value=["src/app.py"]), \
         patch("app.depsops.new_dependency.file_text_at") as fetch:
        assert find_added_packages(GitHubRepo("u", "r", "t"), 5, _DETAIL) == []
    fetch.assert_not_called()
