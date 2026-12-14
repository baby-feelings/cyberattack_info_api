"""GitHub の認証と、スキャン対象（DEPSCAN・CODESCAN・DEPSOPS 共通）。

`Settings`（`app.core.config`）が、ほかの部品と一緒に継承する。環境変数名は、分ける前と同じ。
"""
from pydantic import field_validator
from pydantic_settings import BaseSettings


class GitHubSettings(BaseSettings):
    # GitHub API の認証と、スキャン対象（DEPSCAN・CODESCAN・DEPSOPS 共通）
    # GitHub API 認証用 PAT（fine-grained, Contents: Read-only 推奨）
    GITHUB_TOKEN: str = ""
    # スキャン対象リポジトリのオーナー（GitHub ユーザー名）
    GITHUB_USERNAME: str
    # スキャン対象外のリポジトリ（カンマ区切りの `owner/name`。大文字小文字は区別しない）。
    # DEPSCAN・CODESCAN・DEPSOPS のすべてで対象外にする。すでにあるデータと起票済みの
    # Issue は、毎日のクリーンアップで片付ける（Issue #342。学習用の脆弱なアプリ等を想定）
    SCAN_EXCLUDE_REPOS: str = ""
    # 運用を停止したアプリのリポジトリ（カンマ区切りの `owner/name`。大文字小文字は区別しない）。
    # ダッシュボードの DEPSCAN・DEPSOPS・CODESCAN で「運用中」「運用停止中」に分けて見られる
    # ようにする。
    # スキャンは止めない（止めるのは SCAN_EXCLUDE_REPOS）。載っていないリポジトリは運用中として扱う
    INACTIVE_REPOS: str = ""

    @field_validator("SCAN_EXCLUDE_REPOS", "INACTIVE_REPOS")
    @classmethod
    def _validate_repo_list(cls, value: str) -> str:
        """`owner/name` 形式でない指定は、起動時に弾く（書き間違いに気づかない事故を防ぐ）。"""
        for entry in (e.strip() for e in value.split(",") if e.strip()):
            owner, _, name = entry.partition("/")
            if not owner or not name or "/" in name:
                raise ValueError(
                    "SCAN_EXCLUDE_REPOS・INACTIVE_REPOS は 'owner/name' を"
                    "カンマ区切りで指定してください: "
                    f"{entry!r}",
                )
        return value
