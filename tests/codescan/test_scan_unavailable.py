"""tarball を取得できないリポジトリの扱い（空のリポジトリ・ログに出さないトークン）のテスト。"""
import os

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("GITHUB_USERNAME", "test-github-user")

from unittest.mock import patch

import httpx
import pytest

from app.codescan.crawler import scan_repo  # noqa: E402
from app.core.github.repo import GitHubRepo  # noqa: E402

_SECRET = "SECRETDOWNLOADTOKEN"
_URL = f"https://codeload.github.com/o/r/legacy.tar.gz/main?token={_SECRET}"


def _error(status: int, text: str = "") -> httpx.HTTPStatusError:
    request = httpx.Request("GET", _URL)
    response = httpx.Response(status, request=request, text=text)
    return httpx.HTTPStatusError(f"Client error '{status}' for url '{_URL}'",
                                 request=request, response=response)


class TestTarballErrors:
    def test_失敗の例外に_取得用のトークンを含めない(self):
        with patch("app.core.github.api.GitHubApi.get", side_effect=_error(404)):
            with pytest.raises(httpx.HTTPStatusError) as raised:
                GitHubRepo("o", "r", "t").tarball("main")

        assert _SECRET not in str(raised.value)
        assert "404" in str(raised.value) and "o/r" in str(raised.value)
        assert raised.value.__suppress_context__
        assert raised.value.response.status_code == 404


class TestScanEmptyRepository:
    def test_空のリポジトリは_失敗にせず検知なしにする(self):
        with patch.object(GitHubRepo, "tarball", side_effect=_error(404)), \
                patch.object(GitHubRepo, "is_empty", return_value=True):
            records = scan_repo("o/r", "main", "t", scanners=[])

        assert records == []

    def test_空でないリポジトリの404は_これまでどおり失敗にする(self):
        with patch.object(GitHubRepo, "tarball", side_effect=_error(404)), \
                patch.object(GitHubRepo, "is_empty", return_value=False):
            with pytest.raises(httpx.HTTPStatusError):
                scan_repo("o/r", "main", "t", scanners=[])


class TestIsEmpty:
    def test_409と空の文言なら_空(self):
        error = _error(409, '{"message":"Git Repository is empty."}')
        with patch("app.core.github.api.GitHubApi.get", side_effect=error):
            assert GitHubRepo("o", "r", "t").is_empty() is True

    def test_確かめられないときは_空とみなさない(self):
        with patch("app.core.github.api.GitHubApi.get", side_effect=_error(500)):
            assert GitHubRepo("o", "r", "t").is_empty() is False

    def test_コミットがあれば_空ではない(self):
        ok = httpx.Response(200, json=[{}])
        with patch("app.core.github.api.GitHubApi.get", return_value=ok):
            assert GitHubRepo("o", "r", "t").is_empty() is False
