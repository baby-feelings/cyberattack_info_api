"""リポジトリの設定の収集（GitHub API。判定は `checks`）。

取得できなかった項目は、`None`（取得不可）で返し、「設定が無い」（空・False）と区別する。
権限不足・機能が使えないプランは、403・404 になる。それ以外の失敗（5xx・通信）は、例外で伝える。
"""
import logging
from collections.abc import Callable
from dataclasses import dataclass
from http import HTTPStatus
from typing import Any

from app.core.github.api import MAX_PER_PAGE, GitHubApi
from app.core.github.repo import GitHubRepo
from app.posture.repo_audit.webhooks import hook_url, sanitize_url, url_fingerprint

logger = logging.getLogger(__name__)

# 非公開の無料リポジトリで、ブランチ保護の取得が 403 になるときの、応答の文言
_UPGRADE_HINT = "upgrade"


# 権限不足・機能が使えないときのステータス（「取得不可」として扱う）
_UNAVAILABLE_STATUSES = frozenset({HTTPStatus.FORBIDDEN, HTTPStatus.NOT_FOUND})


@dataclass(frozen=True)
class _Fetched:
    """1回の取得の結果（ステータスと本文）。"""

    status: int
    body: Any

    @property
    def unavailable(self) -> bool:
        """取得できなかったか（権限不足・機能が使えない）。"""
        return self.status in _UNAVAILABLE_STATUSES

    @property
    def message(self) -> str:
        """GitHub が返した説明の文言（小文字。無ければ空）。"""
        return str((self.body or {}).get("message", "")).lower()


def _fetch(api: GitHubApi, path: str, **params: Any) -> _Fetched:
    """GET する。403・404 は「取得不可」の結果として返し、それ以外の失敗は例外で伝える。

    回数制限の 403 は、`api.get` が例外にする（権限不足と取り違えると、点検できていない項目を
    除いたスコアを保存してしまう）。
    """
    response = api.get(path, params=params or None, allow=_UNAVAILABLE_STATUSES)
    try:
        body = response.json() if response.content else None
    except ValueError:
        # エラーの本文は、JSON とは限らない。成功の応答が壊れているときは、失敗として伝える
        if response.status_code not in _UNAVAILABLE_STATUSES:
            raise
        body = {}
    return _Fetched(response.status_code, body)


def _list_or_none(api: GitHubApi, path: str, **params: Any) -> list[dict[str, Any]] | None:
    fetched = _fetch(api, path, per_page=MAX_PER_PAGE, **params)
    return None if fetched.unavailable else list(fetched.body or [])


def _ruleset_protection(api: GitHubApi, repo: GitHubRepo, branch: str) -> Any:
    """ルールセット（有効なもの）による、ブランチの保護。従来のブランチ保護と同じ形（辞書・False）で返す。

    GitHub の新しい保護の仕組み（Rulesets）は、従来のブランチ保護の API には出ない。
    ブランチに効いている規則（`GET /rules/branches/{branch}`）のうち、
    必須の PR（`pull_request`）と必須のチェック（`required_status_checks`）を、
    従来の項目名（`required_pull_request_reviews`・`required_status_checks`）に換算する。
    規則が1つも無ければ、未保護。
    """
    fetched = _fetch(api, repo.path(f"/rules/branches/{branch}"))
    if fetched.unavailable or not isinstance(fetched.body, list) or not fetched.body:
        return False
    types = {str(rule.get("type")) for rule in fetched.body if isinstance(rule, dict)}
    protection: dict[str, Any] = {}
    if "pull_request" in types:
        protection["required_pull_request_reviews"] = {"via": "ruleset"}
    if "required_status_checks" in types:
        protection["required_status_checks"] = {"via": "ruleset"}
    return protection


def _branch_protection(api: GitHubApi, repo: GitHubRepo, branch: str) -> Any:
    """既定ブランチの保護。設定の辞書・False（未保護）・"not_enforceable"（設定できない）・None（取得不可）。

    従来のブランチ保護が無い（未保護）ときは、ルールセットによる保護も調べる。
    """
    fetched = _fetch(api, repo.path(f"/branches/{branch}/protection"))
    if fetched.status == HTTPStatus.NOT_FOUND:
        # 「保護されていない」と「リポジトリが見えない」は、メッセージで区別する
        unprotected = "not protected" in fetched.message
        return _ruleset_protection(api, repo, branch) if unprotected else None
    if fetched.status == HTTPStatus.FORBIDDEN:
        return "not_enforceable" if _UPGRADE_HINT in fetched.message else None
    return dict(fetched.body or {})


def collect(repo: GitHubRepo, default_branch: str) -> dict[str, Any]:
    """1リポジトリの設定を集める。"""
    with repo.api() as api:
        info = _fetch(api, repo.path(""))
        repo_info = None if info.unavailable else dict(info.body)
        # Dependabot alerts: 204=有効・404=無効（リポジトリが見えない場合と、区別できない）
        alerts_status = _fetch(api, repo.path("/vulnerability-alerts")).status
        vulnerability_alerts: bool | None
        if alerts_status == HTTPStatus.FORBIDDEN:
            vulnerability_alerts = None
        else:
            vulnerability_alerts = alerts_status != HTTPStatus.NOT_FOUND
        collaborators = _list_or_none(api, repo.path("/collaborators"), affiliation="direct")
        return {
            "repo": repo_info,
            "vulnerability_alerts": vulnerability_alerts,
            "branch_protection": _branch_protection(api, repo, default_branch),
            "keys": _list_or_none(api, repo.path("/keys")),
            "hooks": _list_or_none(api, repo.path("/hooks")),
            "collaborators": collaborators,
        }


def snapshot_of(raw: dict[str, Any]) -> dict[str, list[str] | None]:
    """デプロイキー・Webhook・共同編集者の、識別子の一覧（変化の検知用。取得不可は None）。

    名前（タイトル）だけでは、同名のキーの差し替えや、権限の変更（読み取り→書き込み）を見逃すため、
    一意な ID と権限を含める。Webhook の URL は、認証情報・クエリを除いて持つ。
    """

    def identities(
        items: list[dict[str, Any]] | None, make: Callable[[dict[str, Any]], str],
    ) -> list[str] | None:
        return None if items is None else sorted(make(i) for i in items)

    return {
        "keys": identities(
            raw.get("keys"),
            lambda k: (
                f"{k.get('id')}:{k.get('title')}:{'ro' if k.get('read_only', True) else 'rw'}"
            ),
        ),
        "hooks": identities(
            raw.get("hooks"),
            lambda h: (
                f"{h.get('id')}:{sanitize_url(hook_url(h))}#{url_fingerprint(hook_url(h))}"
            ),
        ),
        "collaborators": identities(
            raw.get("collaborators"),
            lambda c: f"{c.get('login')}:{c.get('role_name') or 'unknown'}",
        ),
    }
