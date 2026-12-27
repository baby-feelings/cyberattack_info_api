"""稼働中のイメージの報告を、`main` の宣言と比べる。

宣言（`repo_images`。GitHub の `main` から読んだもの）と、
サーバーが報告した稼働中のイメージを比べる。
比べるのは、設定 `RUNNING_IMAGE_REPORT_TOKENS` に書いた compose ファイルの行だけ
（開発用の compose や Dockerfile は、どのサーバーでも動いていないため、対象にしない）。
"""
import hmac
import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Self

from app.core.config import settings
from app.core.db_utils import as_utc
from app.posture.image_watch.models import RepoImage, RunningImageReport
from app.posture.image_watch.reference import ImageReference

logger = logging.getLogger(__name__)

# 報告の対象・行を特定するキー: (リポジトリ, compose ファイルのパス)
TargetKey = tuple[str, str]


@dataclass(frozen=True)
class ReportTarget:
    """報告の対象（1 つのサーバーが動かしている compose ファイル）と、その報告の鍵。"""

    repo_full_name: str
    compose_path: str
    token: str = field(repr=False)  # 鍵は、ログに出さない

    @property
    def key(self) -> TargetKey:
        return self.repo_full_name, self.compose_path

    def accepts(self, token: str) -> bool:
        """この対象の鍵か（時間差で推測されないように比べる）。"""
        return hmac.compare_digest(token.encode(), self.token.encode())


class ReportTargets:
    """設定に書いた、報告の対象の一覧。"""

    def __init__(self, targets: Iterable[ReportTarget]) -> None:
        self._targets = tuple(targets)

    @classmethod
    def from_settings(cls) -> Self:
        """形式は、設定の読み込み時に検証済み。"""
        return cls(ReportTarget(*entry) for entry in settings.running_image_report_entries())

    def find_by_token(self, token: str) -> ReportTarget | None:
        return next((target for target in self._targets if target.accepts(token)), None)

    @property
    def keys(self) -> set[TargetKey]:
        return {target.key for target in self._targets}


class RunningImages:
    """1 回の報告に含まれる、稼働中のイメージ。"""

    def __init__(self, references: Iterable[ImageReference]) -> None:
        self._references = tuple(references)

    @classmethod
    def from_report(cls, report: RunningImageReport) -> Self:
        return cls(ImageReference.parse(service["image"]) for service in report.services)

    def tags_of(self, image: str) -> list[str]:
        """そのイメージの、動いているタグ（動いていなければ空）。"""
        return [ref.tag for ref in self._references if ref.name == image]


class RunningComparison:
    """対象ごとの新しい報告と、宣言の行を突き合わせる。"""

    def __init__(
        self, targets: ReportTargets, reports: Iterable[RunningImageReport], now: datetime,
    ) -> None:
        max_age = timedelta(hours=settings.RUNNING_IMAGE_REPORT_MAX_AGE_HOURS)
        self._covered = targets.keys
        self._running = {
            (report.repo_full_name, report.compose_path): RunningImages.from_report(report)
            for report in reports
            if now - as_utc(report.received_at) <= max_age
        }

    def apply(self, rows: Iterable[RepoImage]) -> None:
        """各行に、稼働中の状態を書き込む（対象外の行は、状態を消す）。"""
        found: set[TargetKey] = set()
        for row in rows:
            key = (row.repo_full_name, row.source_path)
            if key not in self._covered:
                row.clear_running()
                continue
            found.add(key)
            row.observe_running(self._running.get(key))

        for repo, path in self._covered - found:
            logger.warning("IMAGEWATCH: no image found for a report target: %s:%s", repo, path)
