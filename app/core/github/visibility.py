"""リポジトリの公開範囲。"""
from collections.abc import Mapping
from enum import StrEnum
from typing import Any


class RepoVisibility(StrEnum):
    """公開範囲（値は、DB の `repo_visibility` 列・API に使う文字列）。"""

    PUBLIC = "public"
    PRIVATE = "private"

    @classmethod
    def of(cls, repo_info: Mapping[str, Any]) -> "RepoVisibility":
        """GitHub API のリポジトリ情報（`private`）から求める。"""
        return cls.PRIVATE if repo_info.get("private") else cls.PUBLIC
