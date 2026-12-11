"""新規パッケージの判定に使う GitHub 取得（PR の変更ファイル・指定コミットのファイル）のテスト。
外部HTTP通信は全てモックする（Issue #656）。
"""
import os
from unittest.mock import MagicMock, patch

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")

import httpx  # noqa: E402
import pytest  # noqa: E402

from app.core.github.repo import GitHubRepo  # noqa: E402
from app.depsops.github_client import file_text_at, list_pull_request_files  # noqa: E402


def _client(get=None):
    client = MagicMock()
    client.__enter__ = MagicMock(return_value=client)
    client.__exit__ = MagicMock(return_value=False)
    client.get = get
    return client


def _response(json_data=None, text="", status_code=200):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json = MagicMock(return_value=json_data)
    resp.text = text
    resp.raise_for_status = MagicMock()
    return resp


def _repo():
    return GitHubRepo.from_full_name("o/r", "tok")


def test_list_pull_request_files_returns_paths():
    """PR の変更ファイルのパスを、順に返す。"""
    files = [{"filename": "package-lock.json"}, {"filename": "src/a.ts"}]
    client = _client(MagicMock(return_value=_response(files)))
    with patch("httpx.Client", return_value=client):
        assert list_pull_request_files(_repo(), 7) == ["package-lock.json", "src/a.ts"]


def test_file_text_at_returns_text_for_ref():
    """指定したコミットの時点のファイルの本文を返す。"""
    get = MagicMock(return_value=_response(text="requests==2.0\n"))
    with patch("httpx.Client", return_value=_client(get)):
        assert file_text_at(_repo(), "requirements.txt", "abc123") == "requests==2.0\n"
    assert get.call_args.kwargs["params"] == {"ref": "abc123"}


def test_file_text_at_returns_empty_when_file_missing():
    """その時点にファイルが無ければ（404）、空文字列。新しく作られたロックファイルを扱うため。"""
    err = httpx.HTTPStatusError(
        "nf", request=MagicMock(), response=MagicMock(status_code=404),
    )
    get = MagicMock(side_effect=err)
    with patch("httpx.Client", return_value=_client(get)):
        assert file_text_at(_repo(), "package-lock.json", "abc123") == ""


def test_file_text_at_propagates_other_errors():
    """404 以外の失敗は握りつぶさない（「確認できなかった」を「新規なし」にしない）。"""
    err = httpx.HTTPStatusError(
        "boom", request=MagicMock(), response=MagicMock(status_code=500),
    )
    get = MagicMock(side_effect=err)
    with patch("httpx.Client", return_value=_client(get)), pytest.raises(httpx.HTTPStatusError):
        file_text_at(_repo(), "package-lock.json", "abc123")
