"""ログに出る URL の `token=` を伏せるフィルターのテスト。"""
import logging

import httpx

from app.core.net.log_redaction import RedactUrlTokens, install_url_token_redaction


def _record(msg, *args) -> logging.LogRecord:
    return logging.LogRecord("httpx", logging.INFO, __file__, 1, msg, args, None)


def test_引数のURLに含まれるtokenを伏せる():
    url = httpx.URL("https://codeload.github.com/o/r/tar.gz/main?token=SECRET123&x=1")
    record = _record('HTTP Request: %s %s "%s"', "GET", url, "HTTP/1.1 200 OK")

    assert RedactUrlTokens().filter(record) is True

    message = record.getMessage()
    assert "SECRET123" not in message
    assert "token=***&x=1" in message and "200 OK" in message


def test_tokenの無いログは変えない():
    record = _record("tokens: %d", 3)
    RedactUrlTokens().filter(record)
    assert record.args == (3,) and record.getMessage() == "tokens: 3"


def test_ルートロガーの全ハンドラーに入れる():
    handler = logging.NullHandler()
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        install_url_token_redaction()
        install_url_token_redaction()
        assert sum(isinstance(f, RedactUrlTokens) for f in handler.filters) == 1
    finally:
        root.removeHandler(handler)
