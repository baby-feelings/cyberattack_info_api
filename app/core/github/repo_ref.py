"""リポジトリ一覧（`list_target_repos`）の 1 件から、走査に使う値を取り出す。"""
from dataclasses import dataclass
from typing import Any

# 既定ブランチが返らないとき（空のリポジトリなど）に使う名前
FALLBACK_BRANCH = "main"


@dataclass(frozen=True)
class RepoRef:
    """走査するリポジトリの名前と、既定ブランチ。"""

    full_name: str
    default_branch: str

    @classmethod
    def from_api(cls, info: dict[str, Any]) -> "RepoRef":
        """GitHub API のリポジトリ情報から作る。"""
        return cls(info["full_name"], info.get("default_branch") or FALLBACK_BRANCH)
