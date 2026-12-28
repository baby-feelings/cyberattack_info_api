"""ログに出る URL の認証情報（クエリの `token=`）を伏せる。

非公開リポジトリの tarball は、一時トークンをクエリに持つ URL へ転送される。通信ライブラリ
（httpx）は、要求した URL を INFO で記録するため、そのままではトークンがログに残る。
"""
import logging
import re

_TOKEN_PARAM = re.compile(r"([?&]token=)[^&\s\"']+")


class RedactUrlTokens(logging.Filter):
    """ログの本文にある `token=` の値を `***` に置き換える（ログは捨てない）。"""

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        redacted = _TOKEN_PARAM.sub(r"\1***", message)
        if redacted != message:
            record.msg, record.args = redacted, ()
        return True


def install_url_token_redaction() -> None:
    """ルートロガーの全ハンドラーに、伏せ字のフィルターを1つだけ入れる。"""
    for handler in logging.getLogger().handlers:
        if not any(isinstance(f, RedactUrlTokens) for f in handler.filters):
            handler.addFilter(RedactUrlTokens())
