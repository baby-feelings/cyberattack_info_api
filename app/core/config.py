"""アプリケーション設定モジュール。
.env ファイルから環境変数を読み込み、型安全な設定オブジェクトを提供する。

設定は、ドメイン別の部品（`app.core.config_groups`）に分けてあり、`Settings` が全部を継承する。
部品をまたぐ検証（本番での起動時の確認）だけを、ここに置く。
"""
from pydantic import model_validator
from pydantic_settings import SettingsConfigDict

from app.core.config_groups import (
    AuthSettings,
    CoreSettings,
    CrawlerSettings,
    DefenseSettings,
    GitHubSettings,
    PostureSettings,
)
from app.core.net.hosts import is_loopback_host

# 本番で求める SESSION_SECRET_KEY の最小の長さ（HS256 の署名鍵として十分な長さ）
_MIN_SESSION_SECRET_LENGTH = 32

class Settings(
    CoreSettings, CrawlerSettings, GitHubSettings, AuthSettings, PostureSettings, DefenseSettings,
):
    @model_validator(mode="after")
    def _require_public_urls_in_production(self) -> "Settings":
        """本番では、公開 URL が localhost のままの起動を弾く（Fail Fast）。

        既定値は開発用。本番の設定漏れのまま起動すると、GitHub ログインのリダイレクトや
        通知のリンク、CORS が、開発用の URL を向いて、気づきにくい不具合になる。
        """
        if self.ENVIRONMENT != "production":
            return self
        for name in ("DASHBOARD_URL", "API_BASE_URL_FOR_OAUTH"):
            host = getattr(self, name).split("://", 1)[-1].split("/", 1)[0].rsplit(":", 1)[0]
            if is_loopback_host(host):
                raise ValueError(
                    f"本番では {name} を、公開 URL で指定してください（.env.production）: "
                    f"{getattr(self, name)}"
                )
        return self

    @model_validator(mode="after")
    def _require_session_secret_in_production(self) -> "Settings":
        """本番では、SESSION_SECRET_KEY が空・短いままの起動を弾く（Fail Fast）。

        未設定でも認証のバイパスにはならない（デコードは None を返して拒否する）が、
        GitHub ログインと MCP のトークン発行が、静かに動かなくなる。起動時に気づけるようにする。
        """
        too_short = len(self.SESSION_SECRET_KEY) < _MIN_SESSION_SECRET_LENGTH
        if self.ENVIRONMENT == "production" and too_short:
            raise ValueError(
                f"本番では SESSION_SECRET_KEY を {_MIN_SESSION_SECRET_LENGTH} 文字以上で"
                "指定してください（.env.production）",
            )
        return self

    model_config = SettingsConfigDict(
        # 環境に応じて .env.development または .env.production を使用
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        # 検証エラーの文面に、入力値（鍵・URL）を出さない
        hide_input_in_errors=True,
    )


# シングルトンとしてアプリ全体で共有
# mypy は env_file からの値注入を認識できないため type: ignore を使用
settings = Settings()  # type: ignore[call-arg]
