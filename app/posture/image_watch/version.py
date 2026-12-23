"""Docker イメージ・リリースの版（読み取りと比較）。"""
import re
from dataclasses import dataclass
from enum import IntEnum
from functools import total_ordering

# 先頭の `v` は任意。末尾の `-alpine` などの派生の名前は、版の比較に使わない
_VERSION_RE = re.compile(r"v?(\d{1,5}(?:\.\d{1,5}){1,3})(?![\d.])")
# 同じ版に後から足される修正版（例: Grafana の `12.0.1+security-01`。イメージのタグは `-`）
# 試験版（`2.0.0-rc.1` など）。正式版と同じ版と見なすと、正式版での修正に気づけない
_PRERELEASE_RE = re.compile(r"[-.]?(?:alpha|beta|rc|preview)", re.IGNORECASE)
_SECURITY_BUILD_RE = re.compile(r"[+-]security-(\d{1,3})")


class ReleaseLine(IntEnum):
    """修正版が続けて出る系列の単位（値は、版の先頭からいくつの数字で表すか）。"""

    MAJOR = 1  # 例: PostgreSQL の 16
    MINOR = 2  # 例: Python の 3.13


@total_ordering
@dataclass(frozen=True)
class ImageVersion:
    """`13.4.1` のような、2つ以上の数字で書かれた版。"""

    numbers: tuple[int, ...]
    security_build: int = 0

    @classmethod
    def parse(cls, text: str) -> "ImageVersion | None":
        """タグ・リリース名を版として読む。`latest`・`15-alpine` や試験版は None。"""
        match = _VERSION_RE.match(text)
        if match is None or _PRERELEASE_RE.match(text, match.end()):
            return None
        build = _SECURITY_BUILD_RE.match(text, match.end())
        return cls(
            numbers=tuple(int(n) for n in match.group(1).split(".")),
            security_build=int(build.group(1)) if build else 0,
        )

    def line(self, unit: ReleaseLine) -> tuple[int, ...]:
        """指定した単位の系列。"""
        return self.numbers[:unit]

    @property
    def series(self) -> tuple[int, ...]:
        """系列（メジャー.マイナー）。"""
        return self.line(ReleaseLine.MINOR)

    @property
    def precision(self) -> int:
        """いくつの数字で書かれているか（`2.11` は 2。製品によっては、固定された版ではない）。"""
        return len(self.numbers)

    def __lt__(self, other: "ImageVersion") -> bool:
        return (self.numbers, self.security_build) < (other.numbers, other.security_build)

    def __str__(self) -> str:
        base = ".".join(map(str, self.numbers))
        return f"{base}-security-{self.security_build:02d}" if self.security_build else base
