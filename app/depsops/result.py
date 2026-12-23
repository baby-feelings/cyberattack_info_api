"""DEPSOPS の判定結果の値（`PrAction`）と、1回分の結果の入れ物（`DepsopsResult`）。"""
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from app.core.github.visibility import RepoVisibility


class PrAction(StrEnum):
    """PR の判定結果（dependabot_pr_logs.action 列・API の action に使う文字列）。"""

    MERGED = "merged"  # 自動マージ済み
    FLAGGED = "flagged"  # 要確認（自動マージしなかった）
    CLOSED = "closed"  # 旧実装が記録した解消済みの行（今は書き込まず、実行時に掃除する）


@dataclass
class DepsopsResult:
    """判定結果の集まり（1リポジトリ分、または全リポジトリの合計）。"""

    merged: list[dict[str, Any]] = field(default_factory=list)
    flagged: list[dict[str, Any]] = field(default_factory=list)
    resolved: list[dict[str, Any]] = field(default_factory=list)  # DEPSOPS 外で解消済みの PR
    error_count: int = 0

    @property
    def has_records(self) -> bool:
        """履歴（DB）に反映する PR があるか。"""
        return bool(self.merged or self.flagged or self.resolved)

    def add(self, action: PrAction, item: dict[str, Any]) -> None:
        """判定した PR を 1 件加える。"""
        if action == PrAction.MERGED:
            self.merged.append(item)
        elif action == PrAction.FLAGGED:
            self.flagged.append(item)

    def extend(self, other: "DepsopsResult") -> None:
        """ほかの結果（別のリポジトリの分）を足し合わせる。"""
        self.merged.extend(other.merged)
        self.flagged.extend(other.flagged)
        self.resolved.extend(other.resolved)
        self.error_count += other.error_count

    def mark_visibility(self, visibility: RepoVisibility) -> None:
        """判定した PR に、リポジトリの公開範囲を付ける。"""
        for item in (*self.merged, *self.flagged):
            item["repo_visibility"] = visibility
