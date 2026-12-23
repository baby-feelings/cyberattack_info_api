"""リリースの一覧から、使用中の版の更新が必要かを判定する（HTTP・DB に触れない）。"""
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import date
from enum import StrEnum

from app.posture.image_watch.version import ImageVersion, ReleaseLine


class ImageState(StrEnum):
    """使用中のイメージの状態。DB・API・画面で同じ値を使う。"""

    OUTDATED = "outdated"  # 要更新
    OK = "ok"  # 確認した範囲で、要更新の版は無い
    UNMONITORED = "unmonitored"  # 監視できない（対応表に無い・版が固定されていない）
    UNKNOWN = "unknown"  # 確認できていない（取得の失敗・使用中の版が取得した範囲に無い）


@dataclass(frozen=True)
class Release:
    """製品のリリース1つ。リリースノートの文章は持たない（外部のデータを転載しないため）。"""

    version: ImageVersion
    published_on: date
    url: str
    cves: tuple[str, ...] = ()
    is_security: bool = False


@dataclass(frozen=True)
class Assessment:
    """判定の結果。`recommended` 以降は、要更新のときだけ入る。"""

    state: ImageState
    recommended: str | None = None
    url: str | None = None
    cves: tuple[str, ...] = ()


@dataclass(frozen=True)
class ReleaseHistory(ABC):
    """製品のリリースの一覧。判定のしかたは、取得元で分かる情報に応じてサブクラスが決める。"""

    releases: tuple[Release, ...]

    @abstractmethod
    def assess(self, current: ImageVersion) -> Assessment:
        """使用中の版を判定する。"""


class SecurityNotesHistory(ReleaseHistory):
    """リリースノートから、セキュリティ修正の有無が分かる製品。"""

    def assess(self, current: ImageVersion) -> Assessment:
        fixes = [r for r in self._released_after(current) if r.is_security]
        if not fixes:
            # 使用中の版が一覧に無いと、取得した範囲より前の修正を見落とし得るため、問題なしとしない
            return Assessment(ImageState.OK if self._published_on(current) else ImageState.UNKNOWN)
        recommended = self._recommend(current, fixes)
        cves = {c for r in fixes if r.version <= recommended.version for c in r.cves}
        return Assessment(
            ImageState.OUTDATED, str(recommended.version), recommended.url, tuple(sorted(cves)),
        )

    def _released_after(self, current: ImageVersion) -> list[Release]:
        """使用中より新しいリリース。別の系列は、使用中の版より後の日に公開されたものだけ。

        同じ日に複数の系列へ同じ修正が出るため、別の系列は日付も見る（版だけで比べると、修正済みの版を
        「要更新」と誤る）。使用中の版が一覧に無ければ（古くて載っていないなど）、版だけで比べる。
        """
        published = self._published_on(current) or date.min
        return [
            r for r in self.releases
            if r.version > current
            and (r.version.series == current.series or r.published_on > published)
        ]

    def _published_on(self, version: ImageVersion) -> date | None:
        return next((r.published_on for r in self.releases if r.version == version), None)

    def _recommend(self, current: ImageVersion, fixes: list[Release]) -> Release:
        """同じ系列に修正があればその系列の最新、無ければ全体の最新。"""
        in_series = any(r.version.series == current.series for r in fixes)
        candidates = [
            r for r in self.releases if not in_series or r.version.series == current.series
        ]
        return max(candidates, key=lambda r: r.version)


@dataclass(frozen=True)
class LatestPatchHistory(ReleaseHistory):
    """系列ごとの最新だけが分かる製品（セキュリティ修正の有無は分からない）。"""

    line: ReleaseLine = ReleaseLine.MAJOR

    def assess(self, current: ImageVersion) -> Assessment:
        latest = next(
            (r for r in self.releases if r.version.line(self.line) == current.line(self.line)),
            None,
        )
        if latest is None:
            return Assessment(ImageState.UNMONITORED)
        if latest.version <= current:
            return Assessment(ImageState.OK)
        return Assessment(ImageState.OUTDATED, str(latest.version), latest.url)
