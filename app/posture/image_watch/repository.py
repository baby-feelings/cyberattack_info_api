"""`repo_images` テーブルの永続化。"""
from collections.abc import Iterable

from sqlalchemy.orm import Session

from app.core.db_utils import now_utc
from app.core.findings.operating_status import OperatingStatus, apply_operating_status
from app.core.findings.owner_scope import restrict_to_owner
from app.posture.image_watch.models import RepoImage, RunningImageReport
from app.posture.image_watch.releases import Assessment, ImageState
from app.posture.image_watch.scanner import DetectedImage


class RepoImageRepository:
    """`repo_images` の保存と取得。"""

    def __init__(self, db: Session) -> None:
        self.db = db

    def replace(
        self, repo_full_name: str, results: Iterable[tuple[DetectedImage, Assessment | None]],
    ) -> None:
        """リポジトリのイメージを、今回の検出結果に合わせる。

        知らせた記録を引き継ぐため、同じイメージの行は残して更新し、設定から消えたものだけを消す。
        判定が None（リリース情報を取得できなかった）の行は、前回の判定を残す。
        """
        rows = {
            (r.source_path, r.image, r.tag): r
            for r in self.db.query(RepoImage).filter_by(repo_full_name=repo_full_name)
        }
        now = now_utc()
        try:
            for detected, assessment in results:
                ref = detected.reference
                row = rows.pop((detected.source_path, ref.name, ref.tag), None)
                if row is None:
                    row = RepoImage(
                        repo_full_name=repo_full_name, source_path=detected.source_path,
                        image=ref.name, tag=ref.tag, state=ImageState.UNKNOWN, cve_ids=[],
                    )
                    self.db.add(row)
                if assessment is not None:
                    row.apply(assessment, now)
            for stale in rows.values():
                self.db.delete(stale)
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise

    def all(
        self, owner: str | None = None, operating: OperatingStatus = "all",
    ) -> list[RepoImage]:
        """全件。`owner`（そのオーナーのリポジトリだけ）と、運用状態で絞り込める。"""
        query = restrict_to_owner(self.db.query(RepoImage), RepoImage.repo_full_name, owner)
        query = apply_operating_status(query, RepoImage.repo_full_name, operating)
        return query.order_by(
            RepoImage.repo_full_name, RepoImage.image, RepoImage.source_path, RepoImage.tag,
        ).all()

    def save_report(
        self, repo_full_name: str, compose_path: str, services: list[dict[str, str]],
    ) -> None:
        """稼働中のイメージの報告を保存する（対象ごとに、最新の 1 件だけ）。"""
        self.db.merge(RunningImageReport(
            repo_full_name=repo_full_name, compose_path=compose_path,
            services=services, received_at=now_utc(),
        ))
        self.db.commit()

    def reports(self) -> list[RunningImageReport]:
        return self.db.query(RunningImageReport).all()

    def repos_with_issue(self, operating: OperatingStatus = "all") -> set[str]:
        """Issue に書いた、要更新のイメージがあるリポジトリ。"""
        return {row.repo_full_name for row in self.all(operating=operating) if row.issue_key}
