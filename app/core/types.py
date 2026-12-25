"""アプリ全体で共有する型定義。"""
from enum import StrEnum


class CrawlerType(StrEnum):
    """クローラー種別。値は、DB（`crawler_logs.crawler_type`）・API・ログに出る文字列そのもの。

    種別を足したら、通知の名前（`CRAWLER_LABELS`）と、通知から開くタブ
    （`dashboard_links`）も足す（足し忘れは、テストで検知する）。
    """

    KEV = "KEV"
    OSV = "OSV"
    DEPSCAN = "DEPSCAN"
    DEPSOPS = "DEPSOPS"
    CODESCAN = "CODESCAN"
    CLEANUP = "CLEANUP"
    RUNTIME = "RUNTIME"
    GHALERT = "GHALERT"
    REPOAUDIT = "REPOAUDIT"
    EXTMON = "EXTMON"
    COMMITWATCH = "COMMITWATCH"
    PROJSYNC = "PROJSYNC"
    IMAGEWATCH = "IMAGEWATCH"
    DBBACKUP = "DBBACKUP"
