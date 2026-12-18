"""GitHub ログイン・セッション・MCP の OAuth・トークンの暗号化と、その期限通知・掃除の時刻。

`Settings`（`app.core.config`）が、ほかの部品と一緒に継承する。環境変数名は、分ける前と同じ。
"""
from pydantic import field_validator
from pydantic_settings import BaseSettings


class AuthSettings(BaseSettings):
    # GitHub ログイン（DEPSCAN ダッシュボードのアクセス制御）設定
    # OAuth App の Client ID / Secret（未設定時は /auth/github/* がエラーを返すのみで
    # アプリ全体は起動する。GITHUB_TOKEN 同様のソフトフェイル方針）
    GITHUB_OAUTH_CLIENT_ID: str = ""
    GITHUB_OAUTH_CLIENT_SECRET: str = ""
    # セッショントークン（JWT）の署名鍵。未設定のまま本番運用しないこと
    SESSION_SECRET_KEY: str = ""
    # OAuth の redirect_uri 組み立てに使う、本 API 自身の公開 URL
    # （GitHub OAuth App の Authorization callback URL と scheme まで一致させる必要があるため、
    # リクエストヘッダーから動的に推測せず固定値を持つ）。既定は、開発用の API。
    # 本番は `.env.production` で必ず指定する（localhost のままだと、起動時に失敗する）
    API_BASE_URL_FOR_OAUTH: str = "http://localhost:8000"

    # MCP サーバーを OAuth 2.1 の認可サーバーとして公開する際の issuer URL（Issue #303）。
    # 空なら OAuth 機能は無効（従来の貼り付け方式のトークンのみ）。ドメイン変更時はこの値を
    # 新しい公開 URL（https://...、末尾スラッシュなし）にする
    MCP_OAUTH_ISSUER: str = ""
    # MCP の返却データの、1 項目あたりの最大文字数（Issue #697）。脆弱性の詳細などの長い文章が、
    # 利用側の AI エージェントのコンテキストを圧迫しないよう、超えた分は切り詰める
    # （件数の上限とは別）
    MCP_MAX_TEXT_CHARS: int = 4000

    # ユーザー別Slack通知登録（Issue #227）設定
    # ログイン時に取得したGitHubアクセストークンをDBへ暗号化保存するためのFernet鍵
    # （`python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`
    # で生成）。未設定のまま本番運用しないこと（未設定時はトークンを保存できず、
    # 登録済みユーザーの定期スキャン機能が動作しない）
    TOKEN_ENCRYPTION_KEY: str = ""

    # MCPトークンの期限前通知: 毎日 UTC 16:55（JST 翌日 1:55）
    MCP_EXPIRY_NOTICE_CRON_HOUR_UTC: int = 16
    MCP_EXPIRY_NOTICE_CRON_MINUTE_UTC: int = 55
    # 使われない OAuth 接続・登録の自動整理: 毎日 UTC 17:00（JST 翌日 2:00）
    OAUTH_CLEANUP_CRON_HOUR_UTC: int = 17
    OAUTH_CLEANUP_CRON_MINUTE_UTC: int = 0

    @field_validator("MCP_MAX_TEXT_CHARS")
    @classmethod
    def _validate_mcp_max_text_chars(cls, value: int) -> int:
        """100 文字以上にする（これより短いと、脆弱性の概要すら読めなくなる）。"""
        if value < 100:
            raise ValueError(f"MCP_MAX_TEXT_CHARS は 100 以上で指定してください: {value}")
        return value
