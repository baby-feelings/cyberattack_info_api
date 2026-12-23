"""`repo_images` テーブルの永続化。"""
from collections.abc import Iterable

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.db_utils import now_utc
from app.core.findings.owner_scope import restrict_to_owner
from app.posture.image_watch.models import RepoImage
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

    def delete_repos(self, lower_names: set[str]) -> None:
        """指定したリポジトリ（小文字の `owner/name`）の行を消す（運用を止めたリポジトリ用）。"""
        self.db.query(RepoImage).filter(
            func.lower(RepoImage.repo_full_name).in_(lower_names),
        ).delete(synchronize_session=False)
        self.db.commit()

    def all(self, owner: str | None = None) -> list[RepoImage]:
        """全件。`owner` を指定すると、そのオーナーのリポジトリだけ。"""
        query = restrict_to_owner(self.db.query(RepoImage), RepoImage.repo_full_name, owner)
        return query.order_by(
            RepoImage.repo_full_name, RepoImage.image, RepoImage.source_path, RepoImage.tag,
        ).all()

    def repos_with_issue(self) -> set[str]:
        """Issue に書いた、要更新のイメージがあるリポジトリ。"""
        rows = self.db.query(RepoImage.repo_full_name).filter(RepoImage.issue_key.is_not(None))
        return {row[0] for row in rows.distinct()}
