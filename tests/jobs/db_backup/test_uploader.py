"""バックアップの送信（事前認証リクエストの URL への PUT）のテスト（Issue #787）。"""
import logging
from unittest.mock import MagicMock

import httpx
import pytest

from app.jobs.db_backup import BackupError, uploader

BASE = "https://h.example.com/p/tok-9f3a7c/n/ns/b/bk/o/"


@pytest.fixture
def dump(tmp_path):
    path = tmp_path / "a.dump"
    path.write_bytes(b"PGDMP-data")
    return path


def _serve(monkeypatch, handler):
    """実際の httpx で送る（通信先だけを差し替える）。"""
    client = httpx.Client(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(uploader.httpx, "put", client.put)


@pytest.mark.parametrize("base", [BASE, BASE.rstrip("/")])
def test_name_is_appended_with_or_without_slash(monkeypatch, dump, base):
    sent = []

    def handler(request):
        sent.append((request.method, str(request.url), request.read()))
        return httpx.Response(200)

    _serve(monkeypatch, handler)

    uploader.upload_backup(base, "neon-1.dump", dump)

    assert sent == [("PUT", BASE + "neon-1.dump", b"PGDMP-data")]


def test_rejected_upload_does_not_reveal_url(monkeypatch, dump):
    _serve(monkeypatch, lambda request: httpx.Response(403))

    with pytest.raises(BackupError, match="403") as err:
        uploader.upload_backup(BASE, "neon-1.dump", dump)

    assert "tok-9f3a7c" not in str(err.value)
    assert err.value.__cause__ is None and err.value.__context__ is None


def test_connection_error_does_not_reveal_url(monkeypatch, dump):
    put = MagicMock(side_effect=httpx.ConnectError(f"failed to connect to {BASE}"))
    monkeypatch.setattr(uploader.httpx, "put", put)

    with pytest.raises(BackupError, match="ConnectError") as err:
        uploader.upload_backup(BASE, "neon-1.dump", dump)

    assert "tok-9f3a7c" not in str(err.value)
    assert err.value.__cause__ is None and err.value.__suppress_context__


def test_request_log_does_not_contain_url(monkeypatch, dump, caplog):
    _serve(monkeypatch, lambda request: httpx.Response(200))
    caplog.set_level(logging.DEBUG)

    uploader.upload_backup(BASE, "neon-1.dump", dump)

    assert "tok-9f3a7c" not in caplog.text
    assert logging.getLogger("httpx").level == logging.NOTSET  # 送信のあとは元に戻す
