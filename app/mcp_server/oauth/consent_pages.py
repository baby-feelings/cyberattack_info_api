"""MCP の OAuth で出す HTML（同意画面とエラー画面）と、共通の応答ヘッダー。

外部リソースは読み込まず、画面に出す文字列はすべてエスケープする（流れと判断は `consent.py`）。
"""
import base64
import hashlib
import html

from fastapi.responses import HTMLResponse

from app.mcp_server.oauth import clients as oauth_clients
from app.mcp_server.oauth.services import CONSENT_PATH, SCOPE

NO_STORE = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}

# ページのスタイル。CSP では `unsafe-inline` を許さず、この文字列のハッシュだけを許可する
_STYLE = (
    "body{font-family:system-ui,sans-serif;max-width:34rem;margin:2rem auto;"
    "padding:0 1rem;line-height:1.6}"
    "dl{background:#f4f4f5;padding:.8rem 1rem;border-radius:.5rem}"
    "dt{font-weight:600;margin-top:.4rem}dd{margin:0 0 .2rem 0;word-break:break-all}"
    "button{font-size:1rem;padding:.6rem 1.2rem;margin-right:.6rem;border-radius:.4rem;"
    "border:1px solid #888;cursor:pointer}"
    "button.primary{background:#1f6feb;color:#fff;border-color:#1f6feb}"
    ".note{font-size:.9rem;color:#555}"
)
_STYLE_HASH = base64.b64encode(hashlib.sha256(_STYLE.encode()).digest()).decode()

# 外部リソース・スクリプトは一切読み込まない（スタイルは上のハッシュのみ許可）。
# フレーム埋め込みも禁止。form-action は付けない（許可後の GitHub・拒否後の戻り先への
# リダイレクトを妨げるため）
_CSP = (
    f"default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; "
    "frame-ancestors 'none'; base-uri 'none'"
)


def _page(title: str, body: str, status_code: int = 200) -> HTMLResponse:
    """最小限のスタイルだけを持つ HTML ページ（外部リソースは読み込まない）。"""
    doc = f"""<!doctype html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title>
<style>{_STYLE}</style></head><body>{body}</body></html>"""
    headers = {**NO_STORE, "Content-Security-Policy": _CSP}
    return HTMLResponse(doc, status_code=status_code, headers=headers)


def error_page(message: str, status_code: int = 400) -> HTMLResponse:
    return _page(
        "認可できません",
        f"<h1>認可できません</h1><p>{html.escape(message)}</p>"
        "<p class='note'>接続したいアプリ（Claude Code など）から、"
        "もう一度やり直してください。</p>",
        status_code,
    )


def consent_page(request_id: str, client_name: str, redirect_host: str) -> HTMLResponse:
    name = html.escape(client_name[:oauth_clients.MAX_CLIENT_NAME_CHARS] or "（名前なし）")
    body = f"""<h1>MCP サーバーへの接続を許可しますか？</h1>
<p>次のアプリが、サイバー攻撃情報 API の MCP サーバーへの接続を求めています。</p>
<dl>
<dt>アプリ名（自己申告・未確認）</dt><dd>{name}</dd>
<dt>認可後の戻り先</dt><dd>{html.escape(redirect_host)}</dd>
<dt>権限</dt><dd>{html.escape(SCOPE)}（読み取り専用）</dd>
</dl>
<p>許可すると GitHub でログインして本人確認を行い、あなた専用の読み取りアクセス（有効 1 時間）が
アプリに渡されます。見えるのは公開の脆弱性情報と、<strong>あなたが所有するリポジトリ</strong>の検知結果だけです。
GitHub のリポジトリの内容には触れません。</p>
<p class="note">心当たりがない場合は「拒否」してください。</p>
<form method="post" action="{html.escape(CONSENT_PATH)}">
<input type="hidden" name="request_id" value="{html.escape(request_id)}">
<button class="primary" type="submit" name="action" value="approve">
許可して GitHub でログイン</button>
<button type="submit" name="action" value="deny">拒否</button>
</form>"""
    return _page("MCP サーバーへの接続を許可", body)
