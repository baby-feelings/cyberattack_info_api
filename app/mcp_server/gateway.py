"""MCP ツールが、アプリ自身の REST エンドポイントを呼ぶための窓口（`RestGateway`）。

ツールは検索・検証・シリアライズのロジックを複製せず、REST をプロセス内（ASGI）で呼ぶ薄い層にする。
REST と MCP の挙動が必ず一致し、DEPSCAN / CODESCAN の「本人所有リポジトリのみ」の絞り込みも
REST 側の実装がそのまま効く。ここには、その呼び出しに必要な次の処理をまとめる。

- 呼び出し元（`Principal`）の取り出し（無ければ fail closed）
- 権限に応じた認証ヘッダーの決定（公開情報は API_KEY、user は短命のセッショントークン）
- パラメータの整形（None を除く・`per_page` の上限）
- 応答の検証（user の応答に他人のリポジトリが混じっていたら fail closed。多層防御）
- 外部由来テキストの扱い（データであることの注記・1 項目の長さの上限。`untrusted_text`）
"""
import logging
from http import HTTPStatus
from typing import Any

import httpx
from mcp.server.fastmcp import Context
from mcp.server.fastmcp.exceptions import ToolError

from app.auth.api_key import API_KEY_HEADER
from app.auth.session import create_session_token
from app.core.config import settings
from app.core.findings.owner_scope import owner_prefix
from app.mcp_server.auth import Principal
from app.mcp_server.untrusted_text import UntrustedTextGuard

logger = logging.getLogger(__name__)

# user の応答で、リポジトリ名（`repo_full_name`）を持つ行が入っている項目名。
# すべて本人所有か検証する
# （一覧の `data`・件数の `repos`・対応状況の `overdue`/`by_repo`・取得不可の `unavailable`・
# Dependabot と DEPSCAN の突き合わせの `both`/`only_github`/`only_depscan`）
OWNED_ROW_KEYS = (
    "data", "repos", "overdue", "by_repo", "unavailable", "both", "only_github", "only_depscan",
)

# AI エージェントのコンテキストを圧迫しないよう、1回の取得件数に上限を設ける
MAX_PER_PAGE = 50
# REST への内部呼び出し（ASGI で直接つなぐため、実際には通信しない）の見かけ上の URL
_INTERNAL_BASE_URL = "http://mcp.internal"


def principal_of(ctx: Context) -> Principal:
    """認証ミドルウェアが載せた呼び出し元を取り出す（無ければ fail closed）。"""
    request = ctx.request_context.request
    principal = getattr(getattr(request, "state", None), "principal", None)
    if not isinstance(principal, Principal):
        raise ToolError("認証情報を確認できませんでした。")
    return principal


def credentials_for(principal: Principal, *, private: bool) -> dict[str, str]:
    """REST をプロセス内で呼ぶときの認証ヘッダーを、権限に応じて決める。"""
    if not private:
        # 公開情報の読み取り。ツールは GET の許可リストのみなので、内部では API_KEY を使う
        return {API_KEY_HEADER: settings.API_KEY}
    if principal.kind == "admin":
        return {API_KEY_HEADER: settings.API_KEY}
    if principal.kind == "user" and principal.username:
        # REST 側が本人所有リポジトリのみに絞る。短命のセッショントークンを内部で発行して渡す
        return {"Authorization": f"Bearer {create_session_token(principal.username)}"}
    raise ToolError(
        "DEPSCAN / CODESCAN の参照には、GitHub ログインで発行した MCP トークンが必要です。"
        "（ダッシュボードのメニューから発行し、Authorization: Bearer で渡してください）"
    )


def _repo_names(node: Any) -> list[str]:
    """応答の中（深い位置も含む）の、`repo_full_name` の値をすべて集める。"""
    if isinstance(node, dict):
        found = [str(v) for k, v in node.items() if k == "repo_full_name"]
        return found + [name for v in node.values() for name in _repo_names(v)]
    if isinstance(node, list):
        return [name for item in node for name in _repo_names(item)]
    return []


def enforce_owner(principal: Principal, payload: dict[str, Any]) -> None:
    """user の応答に他人のリポジトリが混じっていないことを検証する（多層防御・fail closed）。

    決まったキー（OWNED_ROW_KEYS）の行は、`repo_full_name` が無い行も不正とみなす。
    それに加えて、どのキーの下でも（深い位置でも）`repo_full_name` が他人のものなら不正とする。
    新しい私的ツールが別のキーで返しても、検証の追加漏れで素通りしないため（Issue #739）。
    """
    if principal.kind != "user":
        return
    if not principal.username:
        # ユーザー名が無いまま、所有の判定はできない（fail closed）
        raise ToolError("認証情報を確認できませんでした。")
    prefix = owner_prefix(principal.username)
    rows = [row for key in OWNED_ROW_KEYS for row in payload.get(key, [])]
    names = _repo_names(payload)
    if any(not str(row.get("repo_full_name", "")).startswith(prefix) for row in rows) or any(
        not name.startswith(prefix) for name in names
    ):
        logger.error("MCP owner isolation violated for user=%s", principal.username)
        raise ToolError("アクセス権のないデータが含まれていたため、応答を返せません。")


def clean_params(params: dict[str, Any]) -> dict[str, Any]:
    """None のパラメータを除く。per_page は上限を超えないようにする。"""
    cleaned = {k: v for k, v in params.items() if v is not None}
    if "per_page" in cleaned:
        cleaned["per_page"] = max(1, min(int(cleaned["per_page"]), MAX_PER_PAGE))
    return cleaned


class RestGateway:
    """1回のツール呼び出しに対応する、REST への窓口（呼び出し元の権限を保持する）。"""

    def __init__(self, ctx: Context, guard: UntrustedTextGuard | None = None) -> None:
        self._ctx = ctx
        self.principal = principal_of(ctx)
        self.guard = guard or UntrustedTextGuard()

    async def get(
        self, path: str, params: dict[str, Any] | None = None, *, private: bool = False,
    ) -> Any:
        """アプリ自身の REST エンドポイント（GET）をプロセス内で呼び、JSON を返す。"""
        headers = credentials_for(self.principal, private=private)
        # MCP のサブアプリ内では request.app が MCP 自身を指すため、認証ミドルウェアが控えた
        # 外側の FastAPI アプリ（REST のルートを持つ）を使う
        request = self._ctx.request_context.request
        if request is None:
            raise ToolError("リクエスト情報を確認できませんでした。")
        app = request.state.root_app
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url=_INTERNAL_BASE_URL,
        ) as client:
            resp = await client.get(path, params=clean_params(params or {}), headers=headers)
        if resp.status_code == HTTPStatus.NOT_FOUND:
            raise ToolError("該当するデータが見つかりませんでした。")
        if resp.status_code == HTTPStatus.FORBIDDEN:
            raise ToolError("このデータへのアクセス権がありません。")
        if resp.status_code != HTTPStatus.OK:
            logger.warning("MCP internal call failed: %s -> %s", path, resp.status_code)
            raise ToolError(f"データの取得に失敗しました（HTTP {resp.status_code}）。")
        payload = resp.json()
        if private and isinstance(payload, dict):
            enforce_owner(self.principal, payload)
        return self.guard.apply(payload)
