"""アプリケーション設定モジュール。
.env ファイルから環境変数を読み込み、型安全な設定オブジェクトを提供する。
"""
from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# 本番で求める SESSION_SECRET_KEY の最小の長さ（HS256 の署名鍵として十分な長さ）
_MIN_SESSION_SECRET_LENGTH = 32


class Settings(BaseSettings):
    # データベース接続文字列（例: postgresql://user:pass@host/dbname）
    DATABASE_URL: str

    # API認証キー（X-API-KEY ヘッダーで受け取る固定キー。管理者用・フルアクセス）
    API_KEY: str

    # 公開ダッシュボード用の読み取り専用 API キー（X-API-KEY ヘッダー）。
    # React ダッシュボードのビルド成果物（VITE_ 環境変数）はブラウザに配信され誰でも
    # 抽出できるため、/admin/* も保護する API_KEY をダッシュボードに埋め込まない。
    # 未設定の場合、読み取り専用エンドポイントは API_KEY のみで認証される（後方互換）。
    PUBLIC_API_KEY: str = ""

    # 実行環境識別子（development / production）
    ENVIRONMENT: str = "development"

    # CISA KEV フィードURL（変更があった場合に環境変数で上書き可能）
    CISA_KEV_URL: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )

    # クローラーの実行時刻（UTC）
    CRON_HOUR_UTC: int = 15       # KEV: JST 0:00 = UTC 15:00（毎日の更新の起点）
    CRON_MINUTE_UTC: int = 0
    # OSV: JST 0:05 = UTC 15:05（KEV の5分後）
    OSV_CRON_HOUR_UTC: int = 15
    OSV_CRON_MINUTE_UTC: int = 5

    # Slack 通知用 Webhook URL（未設定時は通知をスキップ）
    SLACK_WEBHOOK_URL: str = ""

    # OSV クローラー設定
    # 直近何日分の脆弱性を取得対象とするか（cutoff フィルター）
    OSV_DAYS: int = 30
    # OSV データの保持期間（日数）: この日数より古い modified レコードを定期削除する
    OSV_RETENTION_DAYS: int = 180

    # 依存ライブラリ脆弱性スキャナー（DEPSCAN）設定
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
    # DEPSCAN: JST 0:10 = UTC 15:10（KEV→OSV の後段）
    DEPSCAN_CRON_HOUR_UTC: int = 15
    DEPSCAN_CRON_MINUTE_UTC: int = 10
    # DEPSCAN データの保持期間（日数）: 解決済み（resolved_at 設定済み）のまま
    # この日数を超えて経過したレコードのみ定期削除する（未解決レコードは対象外）
    DEPSCAN_RETENTION_DAYS: int = 180

    # 自アプリコード脆弱性診断（CODESCAN）設定
    # DEPSCAN の後段に配置: JST 0:40 = UTC 15:40
    CODESCAN_CRON_HOUR_UTC: int = 15
    CODESCAN_CRON_MINUTE_UTC: int = 40
    # CODESCAN データの保持期間（日数）: 解決済み（resolved_at 設定済み）のまま
    # この日数を超えて経過したレコードのみ定期削除する（未解決レコードは対象外）
    CODESCAN_RETENTION_DAYS: int = 180

    # ダッシュボードのURL（末尾スラッシュなし）。Slack通知・GitHub Issue のリンクと、
    # CORS で許可するオリジン（本番）、GitHub ログイン後のリダイレクト先に使う。
    # 既定は、開発用のダッシュボード（Vite）。本番は `.env.production` で必ず指定する
    # （localhost のままだと、起動時に失敗する）。ダッシュボードのドメインを変えたら、ここを変える
    DASHBOARD_URL: str = "http://localhost:5173"

    # 言語・実行環境のバージョン監視（RUNTIME）設定
    # CODESCAN の後段・DEPSOPS の前に配置: JST 0:55 = UTC 15:55
    RUNTIME_CRON_HOUR_UTC: int = 15
    RUNTIME_CRON_MINUTE_UTC: int = 55

    # Dependabot PR 自動運用（DEPSOPS）設定
    # JST 1:10 = UTC 16:10（DEPSCAN の後段。Dependabot が新規検知に反応する時間を確保）
    DEPSOPS_CRON_HOUR_UTC: int = 16
    DEPSOPS_CRON_MINUTE_UTC: int = 10
    # DEPSOPS データの保持期間（日数）: この日数より古い processed_at レコードを定期削除する
    DEPSOPS_RETENTION_DAYS: int = 180

    # 削除済みリポジトリのDEPSCAN/CODESCAN/DEPSOPSデータ削除（Issue #228）設定
    # DEPSOPSの後段: JST 1:25 = UTC 16:25
    REPO_CLEANUP_CRON_HOUR_UTC: int = 16
    REPO_CLEANUP_CRON_MINUTE_UTC: int = 25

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

    # 運用監視（Prometheus）用のメトリクスエンドポイント保護キー。
    # 未設定時は /metrics 自体を無効化する（他の外部連携機能と同じ opt-in パターン）
    METRICS_API_KEY: str = ""

    # ユーザー別Slack通知登録（Issue #227）設定
    # ログイン時に取得したGitHubアクセストークンをDBへ暗号化保存するためのFernet鍵
    # （`python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`
    # で生成）。未設定のまま本番運用しないこと（未設定時はトークンを保存できず、
    # 登録済みユーザーの定期スキャン機能が動作しない）
    TOKEN_ENCRYPTION_KEY: str = ""
    # 登録済みユーザー（GITHUB_USERNAME以外）のリポジトリに対するDEPSCAN/CODESCAN/
    # DEPSOPSの定期実行時刻（UTC）。DEPSOPSの後段: JST 1:40 = UTC 16:40
    USER_CRAWL_CRON_HOUR_UTC: int = 16
    USER_CRAWL_CRON_MINUTE_UTC: int = 40
    # MCPトークンの期限前通知: 毎日 UTC 16:55（JST 翌日 1:55）
    MCP_EXPIRY_NOTICE_CRON_HOUR_UTC: int = 16
    MCP_EXPIRY_NOTICE_CRON_MINUTE_UTC: int = 55
    # 使われない OAuth 接続・登録の自動整理: 毎日 UTC 17:00（JST 翌日 2:00）
    OAUTH_CLEANUP_CRON_HOUR_UTC: int = 17
    OAUTH_CLEANUP_CRON_MINUTE_UTC: int = 0

    # 脆弱性への対応期限（SLA。Issue #404）。検知日から、この日数以内に解決することを目標にする。
    # LOW・重要度不明は期限なし。KEV 掲載済みは SLA_KEV_DAYS に短縮する（重要度が低くても）
    SLA_CRITICAL_DAYS: int = 7
    SLA_HIGH_DAYS: int = 30
    SLA_MEDIUM_DAYS: int = 90
    SLA_KEV_DAYS: int = 7
    # MTTR（平均対応日数）を集計する、解決済みの期間（日）。解決済みの保持期間（180日）以内にする
    SLA_MTTR_WINDOW_DAYS: int = 90
    # 週次の対応状況まとめ（Slack）: 毎週月曜 UTC 0:00（JST 月曜 9:00）
    SLA_DIGEST_DAY_OF_WEEK: str = "mon"
    SLA_DIGEST_CRON_HOUR_UTC: int = 0
    SLA_DIGEST_CRON_MINUTE_UTC: int = 0

    # GitHub のセキュリティアラートの取り込み（Issue #402）: 毎日 UTC 16:00（言語監視の後）
    GHALERT_CRON_HOUR_UTC: int = 16
    GHALERT_CRON_MINUTE_UTC: int = 0

    # GitHub Projects への Issue・PR の自動追加（PROJSYNC）: 毎日 UTC 16:40。PROJSYNC_NUMBER は
    # GITHUB_USERNAME 所有の Project の番号（0 なら無効）。トークンに `project` 権限が必要
    PROJSYNC_NUMBER: int = 0
    PROJSYNC_MAX_ADD: int = 300  # 1回の実行で追加する最大件数（暴走防止）
    PROJSYNC_CRON_HOUR_UTC: int = 16
    PROJSYNC_CRON_MINUTE_UTC: int = 40

    # リポジトリの設定の監査（Issue #398）: 毎日 UTC 15:50（言語監視の前）
    REPOAUDIT_CRON_HOUR_UTC: int = 15
    REPOAUDIT_CRON_MINUTE_UTC: int = 50

    # 本アプリ自身の防御（Issue #406）
    # レート制限: 管理 API・認証系で、1分あたりの上限と、認証失敗の連続によるロックアウト
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_PER_MINUTE: int = 60
    RATE_LIMIT_LOCKOUT_FAILURES: int = 10
    RATE_LIMIT_LOCKOUT_MINUTES: int = 15
    # 監査ログの保持期間（日）
    AUDIT_RETENTION_DAYS: int = 180
    # 鍵の更新期限（YYYY-MM-DD。空なら、通知しない）と、何日前から毎日通知するか
    API_KEY_EXPIRES_ON: str = ""
    GITHUB_TOKEN_EXPIRES_ON: str = ""
    SECRETS_EXPIRY_NOTICE_DAYS: int = 14
    # 鍵の更新期限の通知と、監査ログの掃除: 毎日 UTC 16:50
    SECRET_EXPIRY_CRON_HOUR_UTC: int = 16
    SECRET_EXPIRY_CRON_MINUTE_UTC: int = 50

    # コミットの監視（Issue #405）: 毎日 UTC 15:30。信頼するコミッター（管理者・dependabot・
    # github-actions 以外に足すユーザー。カンマ区切りの GitHub ログイン名）
    TRUSTED_COMMITTERS: str = ""
    # True にすると、信頼するユーザーでも、署名のないコミットを通知する（なりすまし対策。
    # 自分のコミットを、すべて署名している場合に使う）
    COMMITWATCH_REQUIRE_SIGNATURE: bool = False
    COMMITWATCH_CRON_HOUR_UTC: int = 15
    COMMITWATCH_CRON_MINUTE_UTC: int = 30

    # 攻撃試行（探りアクセス）の集計（Issue #588）: Caddy のアクセスログを、毎時 :20 に読む。
    # 急増: 直近7日の中央値の ACCESSPROBE_SPIKE_FACTOR 倍以上、かつ ACCESSPROBE_SPIKE_MIN 件以上。
    # 集中: 1つの IP からの探りが ACCESSPROBE_IP_THRESHOLD 件以上（実データを見て調整する）
    ACCESS_LOG_PATH: str = "/var/log/caddy/access.log"
    ACCESSPROBE_CRON_MINUTE_UTC: int = 20
    ACCESSPROBE_SPIKE_FACTOR: float = 5.0
    ACCESSPROBE_SPIKE_MIN: int = 50
    ACCESSPROBE_IP_THRESHOLD: int = 100

    # 公開サイトの外形監視（Issue #401）: 毎日 UTC 15:45。リポジトリの情報から自動検出するほかに、
    # 足りない URL（https）をカンマ区切りで追加できる（自分の所有するドメインのみ）
    EXTERNAL_MONITOR_URLS: str = ""
    EXTMON_CRON_HOUR_UTC: int = 15
    EXTMON_CRON_MINUTE_UTC: int = 45

    # 検知の例外（受容・誤検知・影響なし。Issue #403）
    # 受容の期限の上限（日）。期限なしの受容は認めない（放置を防ぐ）
    EXCEPTION_MAX_DAYS: int = 365
    # 期限の何日前に再通知するか
    EXCEPTION_EXPIRY_NOTICE_DAYS: int = 7
    # 期限切れ・修正版の公開の確認と通知: 毎日 UTC 16:05（DEPSCAN・CODESCAN・言語監視の後）
    EXCEPTION_CRON_HOUR_UTC: int = 16
    EXCEPTION_CRON_MINUTE_UTC: int = 5

    @field_validator("API_KEY_EXPIRES_ON", "GITHUB_TOKEN_EXPIRES_ON")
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

    @field_validator("SLA_CRITICAL_DAYS", "SLA_HIGH_DAYS", "SLA_MEDIUM_DAYS", "SLA_KEV_DAYS")
    @classmethod
    def _validate_sla_days(cls, value: int) -> int:
        """対応期限は 1 日以上にする（0 や負数だと、検知した瞬間に全件が期限超過になる）。"""
        if value < 1:
            raise ValueError(f"SLA の対応期限は 1 日以上で指定してください: {value}")
        return value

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

    @model_validator(mode="after")
    def _require_public_urls_in_production(self) -> "Settings":
        """本番では、公開 URL が localhost のままの起動を弾く（Fail Fast）。

        既定値は開発用。本番の設定漏れのまま起動すると、GitHub ログインのリダイレクトや
        通知のリンク、CORS が、開発用の URL を向いて、気づきにくい不具合になる。
        """
        if self.ENVIRONMENT != "production":
            return self
        local_hosts = ("localhost", "127.0.0.1", "[::1]")
        for name in ("DASHBOARD_URL", "API_BASE_URL_FOR_OAUTH"):
            host = getattr(self, name).split("://", 1)[-1].split("/", 1)[0].rsplit(":", 1)[0]
            if host in local_hosts:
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
    )


# シングルトンとしてアプリ全体で共有
# mypy は env_file からの値注入を認識できないため type: ignore を使用
settings = Settings()  # type: ignore[call-arg]
