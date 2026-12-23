"""DEPSOPS の PR 判定履歴（`DependabotPrLog`）の永続化を担当するリポジトリ。

判定ロジック（`pr_judge`）・走査の組み立て（`runner`）から DB 操作を切り離す
（関心の分離）。履歴の記録と、解消済み PR の検出をここに集約する。
保持期間の整理（古い行・重複行の削除）は `pr_log_retention.PrLogRetention` が担当する。
"""
import logging
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from app.depsops.models import DependabotPrLog
from app.depsops.result import PrAction

logger = logging.getLogger(__name__)


class PrLogRepository:
    """`DependabotPrLog` テーブルの記録・検索（1つの DB セッションに紐づく）。"""

    def __init__(self, db: Session) -> None:
        self._db = db

    @staticmethod
    def _new_row(
        item: dict[str, Any], action: PrAction, reason: str | None, processed_at: datetime,
    ) -> DependabotPrLog:
        """判定結果（1 件）から、履歴の 1 行を作る。"""
        return DependabotPrLog(
            repo_full_name=item["repo_full_name"],
            pr_number=item["pr_number"],
            title=item["title"],
            action=action,
            reason=reason,
            is_security_update=item.get("is_security_update"),
            compatibility_badge_url=item.get("compatibility_badge_url"),
            repo_visibility=item.get("repo_visibility"),
            processed_at=processed_at,
        )

    def _latest_row(self, item: dict[str, Any]) -> DependabotPrLog | None:
        """同じ PR の、直近の履歴の行（無ければ None）。"""
        return (
            self._db.query(DependabotPrLog)
            .filter(
                DependabotPrLog.repo_full_name == item["repo_full_name"],
                DependabotPrLog.pr_number == item["pr_number"],
            )
            .order_by(DependabotPrLog.processed_at.desc(), DependabotPrLog.id.desc())
            .first()
        )

    def _record_flagged(self, item: dict[str, Any], processed_at: datetime) -> None:
        """「要確認」の PR を記録する。

        同じ理由で「要確認」のまま続く PR は毎日行を追記せず、既存行の判定日時を更新する
        （理由・セキュリティ判定が変わった場合のみ新しい行として履歴に残す）。
        """
        latest = self._latest_row(item)
        if (
            latest is not None
            and latest.action == PrAction.FLAGGED
            and latest.reason == item.get("reason")
            and latest.is_security_update == item.get("is_security_update")
        ):
            latest.title = item["title"]
            latest.compatibility_badge_url = item.get("compatibility_badge_url")
            latest.repo_visibility = item.get("repo_visibility")
            latest.processed_at = processed_at
            return
        self._db.add(self._new_row(item, PrAction.FLAGGED, item.get("reason"), processed_at))

    def _delete_history(self, item: dict[str, Any]) -> None:
        """解決済みの PR の、履歴の全行を削除する。

        DEPSOPS 外の要因で解消した PR は履歴を残さない。「未解決」件数は最新状態が"flagged"の
        PR のみを数えるため集計は変わらず、毎日追記される"flagged"行の肥大化も解消できる
        （自動マージ"merged"の記録は残す）。
        """
        self._db.query(DependabotPrLog).filter(
            DependabotPrLog.repo_full_name == item["repo_full_name"],
            DependabotPrLog.pr_number == item["pr_number"],
        ).delete(synchronize_session=False)

    def record(
        self,
        merged: list[dict[str, Any]],
        flagged: list[dict[str, Any]],
        processed_at: datetime,
        resolved: list[dict[str, Any]] | None = None,
    ) -> None:
        """判定した PR を1件1行で DependabotPrLog に記録し、解決済みPRの履歴を削除する。

        ダッシュボードで「要確認」PR の一覧・理由を後から確認できるようにするための
        履歴テーブル。Slack 通知（実行時点のスナップショットのみ）とは別に保持する。
        """
        for item in merged:
            self._db.add(self._new_row(item, PrAction.MERGED, None, processed_at))
        for item in flagged:
            self._record_flagged(item, processed_at)
        for item in resolved or []:
            self._delete_history(item)
        self._db.commit()

    def find_resolved_flagged(
        self, full_name: str, open_pr_numbers: set[int],
    ) -> list[dict[str, Any]]:
        """当該リポジトリで直近の判定が "flagged"（要確認）のまま記録されているが、
        今回のスキャンで Open な Dependabot PR 一覧に含まれなくなった PR を検出する。

        Dependabot自身による自動クローズ（後続のgrouped PRに統合される等）や、
        人手によるマージ・クローズなど、DEPSOPSの関知しないところで PR が解消される
        ケースがある。これを検知して"closed"として記録しないと、ダッシュボードの
        「未解決」件数（最新状態が"flagged"のPR数）が実態と乖離したまま残り続ける
        （典型例: CI未設定のリポジトリでは全PRが機械的にflaggedになるため、後から
        手動マージやDependabotの自動クローズで解消されても「未解決」表示が減らない）。
        """
        rows = (
            self._db.query(DependabotPrLog)
            .filter(DependabotPrLog.repo_full_name == full_name)
            .order_by(DependabotPrLog.processed_at.desc())
            .all()
        )
        latest_by_pr: dict[int, DependabotPrLog] = {}
        for row in rows:
            latest_by_pr.setdefault(row.pr_number, row)

        return [
            {
                "repo_full_name": full_name,
                "pr_number": row.pr_number,
                "title": row.title,
                "is_security_update": row.is_security_update,
                "compatibility_badge_url": row.compatibility_badge_url,
                "reason": "Dependabotの自動クローズや手動マージ等、DEPSOPS外の要因で解消済み",
            }
            for pr_number, row in latest_by_pr.items()
            if row.action == PrAction.FLAGGED and pr_number not in open_pr_numbers
        ]
