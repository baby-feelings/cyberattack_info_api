"""態勢管理の設定（SLA・アラート・設定の監査・コミット監視・攻撃試行・外形監視・例外・Projects）。

`Settings`（`app.core.config`）が、ほかの部品と一緒に継承する。環境変数名は、分ける前と同じ。
"""
import re

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings

# 影響判断の期限（時間）の既定値。設定・方針・API のスキーマ・通知が、同じ値を参照する（Issue #708）
DEFAULT_SLA_TRIAGE_HOURS = 72

# 稼働中のイメージの報告の鍵 1 件分: `owner/name:compose のパス=鍵（32 文字以上）`
_REPORT_ENTRY_RE = re.compile(
    r"(?P<repo>[\w.-]+/[\w.-]+):(?P<path>[^=,:]+)=(?P<token>[\w-]{32,})"
)


class PostureSettings(BaseSettings):
    # 脆弱性への対応期限（SLA。Issue #404）。検知日から、この日数以内に解決することを目標にする。
    # LOW・重要度不明は期限なし。KEV 掲載済みは SLA_KEV_DAYS に短縮する（重要度が低くても）
    SLA_CRITICAL_DAYS: int = 7
    SLA_HIGH_DAYS: int = 30
    SLA_MEDIUM_DAYS: int = 90
    SLA_KEV_DAYS: int = 7
    # MTTR（平均対応日数）を集計する、解決済みの期間（日）。解決済みの保持期間（180日）以内にする
    SLA_MTTR_WINDOW_DAYS: int = 90
    # 影響判断の期限（時間。Issue #708）。CRITICAL と KEV 掲載済みの検知を、検知から
    # この時間以内に判断（解決 or 例外の登録）する。上の「解決までの期限」とは別の指標
    SLA_TRIAGE_HOURS: int = DEFAULT_SLA_TRIAGE_HOURS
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

    # Docker イメージのセキュリティ修正の監視（IMAGEWATCH）: 毎日 UTC 15:58（言語監視の直後。
    # ほかのジョブと続けて動かし、DB を起こす回数を増やさない）
    IMAGEWATCH_CRON_HOUR_UTC: int = 15
    IMAGEWATCH_CRON_MINUTE_UTC: int = 58
    # 稼働中のイメージの報告（書き込み専用の鍵）。`owner/name:compose のパス=鍵` のカンマ区切り。
    # パスワードと同じ扱い。空なら、報告を受け付けず、照合もしない
    RUNNING_IMAGE_REPORT_TOKENS: SecretStr = SecretStr("")
    # これより古い報告は、当てにしない（報告は 1 日 1 回）
    RUNNING_IMAGE_REPORT_MAX_AGE_HOURS: int = 36

    # Google Play が、公開と更新に要求する最低の targetSdk。引き上げの案内が出たら、手で上げる
    # （https://developer.android.com/google/play/requirements/target-sdk）
    ANDROID_MIN_TARGET_SDK: int = 36

    @field_validator("RUNNING_IMAGE_REPORT_TOKENS")
    @classmethod
    def _validate_report_tokens(cls, value: SecretStr) -> SecretStr:
        """形式・鍵の長さ・鍵の重複を確かめる（エラー文に、値を含めない）。"""
        entries = [part.strip() for part in value.get_secret_value().split(",") if part.strip()]
        if not all(_REPORT_ENTRY_RE.fullmatch(entry) for entry in entries):
            raise ValueError(
                "RUNNING_IMAGE_REPORT_TOKENS は owner/name:パス=鍵（32 文字以上）で指定してください"
            )
        tokens = [entry.rpartition("=")[2] for entry in entries]
        if len(set(tokens)) != len(tokens):
            raise ValueError("RUNNING_IMAGE_REPORT_TOKENS の鍵は、対象ごとに別にしてください")
        return value

    def running_image_report_entries(self) -> list[tuple[str, str, str]]:
        """（リポジトリ, compose のパス, 鍵）の一覧。"""
        matches = (
            _REPORT_ENTRY_RE.fullmatch(part.strip())
            for part in self.RUNNING_IMAGE_REPORT_TOKENS.get_secret_value().split(",")
        )
        return [(m["repo"], m["path"], m["token"]) for m in matches if m]

    # リポジトリの設定の監査（Issue #398）: 毎日 UTC 15:50（言語監視の前）
    REPOAUDIT_CRON_HOUR_UTC: int = 15
    REPOAUDIT_CRON_MINUTE_UTC: int = 50

    # コミットの監視（Issue #405）: 毎日 UTC 15:30。信頼するコミッター（管理者・dependabot・
    # github-actions 以外に足すユーザー。カンマ区切りの GitHub ログイン名）
    TRUSTED_COMMITTERS: str = ""
    # True にすると、信頼するユーザーでも、署名のないコミットを通知する（なりすまし対策。
    # 自分のコミットを、すべて署名している場合に使う）
    COMMITWATCH_REQUIRE_SIGNATURE: bool = False
    COMMITWATCH_CRON_HOUR_UTC: int = 15
    COMMITWATCH_CRON_MINUTE_UTC: int = 30

    # 攻撃試行（探りアクセス）の集計（Issue #588）: Caddy のアクセスログを、
    # ACCESSPROBE_CRON_HOURS_UTC の各時の :20 に読む。毎回 DB に書くため、回数を増やすほど
    # Neon（無料枠）の compute を消費する（毎時だと 1 日 24 回起こしていた。Issue #741）。
    # 既定は 1 日 4 回で、15 時は毎日の収集バッチと重ねる。
    # 急増: 直近7日の中央値の ACCESSPROBE_SPIKE_FACTOR 倍以上、かつ ACCESSPROBE_SPIKE_MIN 件以上。
    # 集中: 1つの IP からの探りが ACCESSPROBE_IP_THRESHOLD 件以上（実データを見て調整する）
    ACCESS_LOG_PATH: str = "/var/log/caddy/access.log"
    # Grafana を公開しているホスト名の先頭（アクセスログを、API と Grafana に分けて数えるため）
    GRAFANA_HOST_PREFIX: str = "grafana."
    ACCESSPROBE_CRON_HOURS_UTC: str = "3,9,15,21"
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

    @field_validator("ACCESSPROBE_CRON_HOURS_UTC")
    @classmethod
    def _validate_accessprobe_hours(cls, value: str) -> str:
        """集計の実行時刻は、0〜23 の時をカンマ区切りで指定する。

        `*` や `*/1` を許すと、気づかないうちに毎時（DB を 1 日 24 回起こす）に戻るため、
        受け付けない。
        """
        hours = [h.strip() for h in value.split(",")]
        if not all(h.isdecimal() and 0 <= int(h) <= 23 for h in hours):
            raise ValueError(
                "ACCESSPROBE_CRON_HOURS_UTC は 0〜23 の時をカンマ区切りで指定してください"
                f"（例: 3,9,15,21）: {value!r}",
            )
        return ",".join(hours)

    @field_validator("SLA_TRIAGE_HOURS")
    @classmethod
    def _validate_sla_triage_hours(cls, value: int) -> int:
        """影響判断の期限は 1 時間以上にする（0 や負数だと、検知した瞬間に全件が超過する）。"""
        if value < 1:
            raise ValueError(f"SLA の影響判断の期限は 1 時間以上で指定してください: {value}")
        return value

    @field_validator("SLA_CRITICAL_DAYS", "SLA_HIGH_DAYS", "SLA_MEDIUM_DAYS", "SLA_KEV_DAYS")
    @classmethod
    def _validate_sla_days(cls, value: int) -> int:
        """対応期限は 1 日以上にする（0 や負数だと、検知した瞬間に全件が期限超過になる）。"""
        if value < 1:
            raise ValueError(f"SLA の対応期限は 1 日以上で指定してください: {value}")
        return value
