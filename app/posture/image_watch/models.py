"""イメージの監視の ORM モデル。"""
from datetime import datetime

from sqlalchemy import JSON, DateTime, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.posture.image_watch.releases import Assessment, ImageState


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
