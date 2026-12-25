"""ダンプを、書き込み専用の事前認証リクエストの URL へ PUT する。"""
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx

from app.jobs.db_backup import BackupError

# 要求の URL をログに出すライブラリ
_URL_LOGGERS = ("httpx", "httpcore")


@contextmanager
def _without_request_logs() -> Iterator[None]:
    """送信の間だけ、要求ログ（URL を含む）を止める。"""
    loggers = [logging.getLogger(name) for name in _URL_LOGGERS]
    levels = [logger.level for logger in loggers]
    for logger in loggers:
        logger.setLevel(logging.WARNING)
    try:
        yield
    finally:
        for logger, level in zip(loggers, levels, strict=True):
            logger.setLevel(level)


def upload_backup(base_url: str, name: str, source: Path, *, timeout_seconds: int = 300) -> None:
    """`base_url`（末尾が `/o/`）の下に、`name` として保存する。

    URL は秘密のため、例外は文面を作り直し、元の例外をつなげない（`from None`）。
    """
    url = f"{base_url.rstrip('/')}/{name}"
    try:
        with _without_request_logs(), source.open("rb") as body:
            response = httpx.put(url, content=body.read(), timeout=timeout_seconds)
    except httpx.HTTPError as exc:
        raise BackupError(f"バックアップを送れません: {type(exc).__name__}") from None
    if not response.is_success:
        raise BackupError(f"バックアップの送信が拒否されました（HTTP {response.status_code}）")
