"""脆弱性の重大度（CVSS の 4 段階）。

値は DB・JSON に保存される文字列そのもの（`Severity.HIGH == "HIGH"`）なので、列や API は変わらない。
CODESCAN・外形監視の `ERROR`/`WARNING`/`INFO` は別の尺度で、ここでは扱わない。
"""
from enum import StrEnum


class Severity(StrEnum):
    """重大度。定義順が、深刻な順（表示順・並び順の基準）。"""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @classmethod
    def parse(cls, value: str | None) -> "Severity | None":
        """文字列から重大度を得る（大文字小文字は無視）。未知・空の値は None。"""
        try:
            return cls((value or "").upper())
        except ValueError:
            return None

    @property
    def rank(self) -> int:
        """深刻な順の位置（0 が最も深刻）。"""
        return SEVERITY_ORDER.index(self)


# 深刻な順。ここに無い値（不明）は、呼び出し側で最後にまとめる
SEVERITY_ORDER: tuple[Severity, ...] = tuple(Severity)

# 不明な重大度の順位（最後）
UNKNOWN_RANK = len(SEVERITY_ORDER)
