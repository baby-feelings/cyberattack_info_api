"""DEPSCAN の値の一覧（値は、DB・API に使う文字列）。"""
from enum import StrEnum


class Reachability(StrEnum):
    """脆弱なパッケージが、ソースから使われているか。"""

    REACHABLE = "reachable"  # import/use を確認した
    UNREACHABLE = "unreachable"  # 該当する拡張子のソースはあるが、import が見つからない
    UNKNOWN = "unknown"  # 判定できない（該当するソースが無い・取得の失敗など）


class PriorityReason(StrEnum):
    """優先度を上げる理由（一覧 API の `priority_reasons`。Issue #135）。"""

    MALICIOUS_PACKAGE = "malicious_package"
    KEV_LISTED = "kev_listed"
    EPSS_HIGH = "epss_high"
    REACHABLE = "reachable"
    PUBLIC_REPO = "public_repo"
    INTERNET_FACING_ASSET = "internet_facing_asset"
    PRODUCTION_ASSET = "production_asset"
    HIGH_IMPORTANCE_ASSET = "high_importance_asset"
