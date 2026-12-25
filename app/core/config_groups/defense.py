"""本アプリ自身の防御（レート制限・監査ログ・鍵の更新期限）。

`Settings`（`app.core.config`）が、ほかの部品と一緒に継承する。環境変数名は、分ける前と同じ。
"""
from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings


class DefenseSettings(BaseSettings):
    # 本アプリ自身の防御（Issue #406）
    # レート制限: 管理 API・認証系で、1分あたりの上限と、認証失敗の連続によるロックアウト
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_PER_MINUTE: int = 60
    # 公開の読み取り（/api/*・/taxii2/*）の上限。ダッシュボードが多数呼ぶため大きい（ロックなし）
    RATE_LIMIT_PUBLIC_PER_MINUTE: int = 600
    RATE_LIMIT_LOCKOUT_FAILURES: int = 10
    RATE_LIMIT_LOCKOUT_MINUTES: int = 15
    # 監査ログの保持期間（日）
    AUDIT_RETENTION_DAYS: int = 180
    # 鍵の更新期限（YYYY-MM-DD。空なら、通知しない）と、何日前から毎日通知するか
    API_KEY_EXPIRES_ON: str = ""
    GITHUB_TOKEN_EXPIRES_ON: str = ""
    SECRETS_EXPIRY_NOTICE_DAYS: int = 14
    # DB のバックアップの送信先（書き込み専用の事前認証リクエストの URL。Issue #787）。
    # パスワードと同じ扱い。空なら、ジョブを登録しない
    DB_BACKUP_UPLOAD_URL: SecretStr = SecretStr("")
    DB_BACKUP_UPLOAD_URL_EXPIRES_ON: str = ""
    # 鍵の更新期限の通知と、監査ログの掃除: 毎日 UTC 16:50
    SECRET_EXPIRY_CRON_HOUR_UTC: int = 16
    SECRET_EXPIRY_CRON_MINUTE_UTC: int = 50

    @field_validator("DB_BACKUP_UPLOAD_URL")
    @classmethod
    def _validate_upload_url(cls, value: SecretStr) -> SecretStr:
        """送信先は、空か https のみ（エラー文に、値を含めない）。"""
        url = value.get_secret_value()
        if url and not url.startswith("https://"):
            raise ValueError("DB_BACKUP_UPLOAD_URL は https:// で始まる URL を指定してください")
        return value

    @field_validator(
        "API_KEY_EXPIRES_ON", "GITHUB_TOKEN_EXPIRES_ON", "DB_BACKUP_UPLOAD_URL_EXPIRES_ON"
    )
    @classmethod
    def _validate_expiry_date(cls, value: str) -> str:
        """鍵の更新期限は、YYYY-MM-DD か空にする（Fail Fast。誤りで、通知が止まらないように）。"""
        if value:
            from datetime import date

            try:
                date.fromisoformat(value)
            except ValueError:
                raise ValueError(f"更新期限は YYYY-MM-DD 形式で指定してください: {value}") from None
        return value
