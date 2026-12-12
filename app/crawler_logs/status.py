"""クローラー実行結果の値（crawler_logs.status 列に保存される文字列）。

値は DB・API では今までどおりの文字列（`SUCCESS == "success"`）なので、列や API は変わらない。
"""
from enum import StrEnum


class CrawlStatus(StrEnum):
    """クローラー実行の結果。"""

    SUCCESS = "success"
    ERROR = "error"
