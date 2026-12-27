"""イメージの監視の ORM モデル。"""
from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING

from sqlalchemy import JSON, DateTime, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.posture.image_watch.releases import Assessment, ImageState

if TYPE_CHECKING:
    from app.posture.image_watch.running import RunningImages


class RunningState(StrEnum):
    """サーバーで稼働中のイメージと、宣言の違い。"""

    MATCH = "match"
    MISMATCH = "mismatch"
    NOT_RUNNING = "not_running"
    STALE = "stale"


# 知らせる状態（`match` は知らせない）
_RUNNING_PROBLEMS = (RunningState.MISMATCH, RunningState.NOT_RUNNING, RunningState.STALE)


class RunningImageReport(Base):
    """サーバーが報告した、稼働中のイメージ（対象の compose ファイルごとに、最新の 1 件）。"""

    __tablename__ = "running_image_reports"

    repo_full_name: Mapped[str] = mapped_column(String(255), primary_key=True)
    compose_path: Mapped[str] = mapped_column(String(500), primary_key=True)
    # `{"service": サービス名, "image": イメージ名}` の一覧
    services: Mapped[list[dict[str, str]]] = mapped_column(JSON, nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class RepoImage(Base):
    """リポジトリの compose ファイル・Dockerfile が使っている Docker イメージと、その判定。"""

    __tablename__ = "repo_images"
    __table_args__ = (
        UniqueConstraint("repo_full_name", "source_path", "image", "tag", name="uq_repo_images"),
        Index("ix_repo_images_repo", "repo_full_name"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    repo_full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    # 由来の設定ファイル（compose・Dockerfile）のパス
    source_path: Mapped[str] = mapped_column(String(1000), nullable=False)
    # イメージの名前（例: grafana/grafana）と、書かれているタグ
    image: Mapped[str] = mapped_column(String(255), nullable=False)
    tag: Mapped[str] = mapped_column(String(128), nullable=False)

    # 判定（`ImageState` の値）。以降の 3 つは、要更新のときだけ入る
    state: Mapped[str] = mapped_column(String(20), nullable=False, default=ImageState.UNKNOWN)
    recommended_version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    release_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    cve_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)

    # Slack で知らせた・Issue に書いた内容の `notice_key`（同じ内容を二度知らせないため。
    # 片方だけ失敗したときに、失敗した方だけをやり直せるよう、別々に持つ）
    notified_key: Mapped[str | None] = mapped_column(String(100), nullable=True)
    issue_key: Mapped[str | None] = mapped_column(String(100), nullable=True)

    # 稼働中の状態（`RunningState` の値。報告の対象でなければ NULL）と、動いているタグ
    running_state: Mapped[str | None] = mapped_column(String(20), nullable=True)
    running_tag: Mapped[str | None] = mapped_column(String(128), nullable=True)
    running_notified_key: Mapped[str | None] = mapped_column(String(150), nullable=True)

    # 最後に判定できた日時（一度も判定できていなければ NULL）
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    @property
    def is_outdated(self) -> bool:
        return self.state == ImageState.OUTDATED

    @property
    def notice_key(self) -> str | None:
        """知らせる内容を表すキー。知らせることが無ければ None。"""
        if self.is_outdated:
            return f"{ImageState.OUTDATED}:{self.recommended_version}"
        return ImageState.UNMONITORED.value if self.state == ImageState.UNMONITORED else None

    @property
    def needs_notice(self) -> bool:
        """まだ Slack で知らせていない内容があるか。"""
        return self.notice_key is not None and self.notice_key != self.notified_key

    @property
    def needs_issue(self) -> bool:
        """まだ Issue に書いていない、要更新の内容があるか。"""
        return self.is_outdated and self.notice_key != self.issue_key

    def observe_running(self, running: "RunningImages | None") -> None:
        """稼働中のイメージと自分の宣言を比べる。`running` が None なら、新しい報告が無い。"""
        if running is None:
            self._set_running(RunningState.STALE)
            return
        tags = running.tags_of(self.image)
        if self.tag in tags:
            self._set_running(RunningState.MATCH, self.tag)
        elif tags:
            self._set_running(RunningState.MISMATCH, tags[0])
        else:
            self._set_running(RunningState.NOT_RUNNING)

    def clear_running(self) -> None:
        """報告の対象でなくなった。"""
        self._set_running(None)

    def _set_running(self, state: RunningState | None, tag: str | None = None) -> None:
        """稼働中の状態を反映する。問題が無くなれば、知らせた記録も消す（再発したら知らせる）。"""
        self.running_state = state
        self.running_tag = tag
        if self.running_notice_key is None:
            self.running_notified_key = None

    @property
    def running_notice_key(self) -> str | None:
        """稼働中の問題を表すキー。問題が無ければ None。"""
        if self.running_state not in _RUNNING_PROBLEMS:
            return None
        return f"{self.running_state}:{self.running_tag or ''}"

    def mark_running_notified(self) -> None:
        """いまの稼働中の問題を、知らせたことにする。"""
        self.running_notified_key = self.running_notice_key

    @property
    def needs_running_notice(self) -> bool:
        key = self.running_notice_key
        return key is not None and key != self.running_notified_key

    @property
    def fix_summary(self) -> str:
        """修正の内容の短い説明（CVE 番号だけ。リリースノートの文章は載せない）。"""
        if not self.cve_ids:
            return "修正版あり（CVE の記載なし。内容は要確認）"
        return f"CVE {len(self.cve_ids)}件: {', '.join(self.cve_ids)}"

    def apply(self, assessment: Assessment, checked_at: datetime) -> None:
        """今回の判定を反映する。"""
        self.state = assessment.state
        self.recommended_version = assessment.recommended
        self.release_url = assessment.url
        self.cve_ids = list(assessment.cves)
        self.checked_at = checked_at
        # 直ったものは記録も消す（あとで再び要更新になったら、また知らせる）
        if self.notice_key is None:
            self.notified_key = None
        if not self.is_outdated:
            self.issue_key = None

    def __repr__(self) -> str:
        return f"<RepoImage {self.repo_full_name} {self.image}:{self.tag} {self.state}>"
