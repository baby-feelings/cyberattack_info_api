"""データ収集（KEV・OSV・DEPSCAN・CODESCAN・RUNTIME・DEPSOPS など）の実行時刻と保持期間。

`Settings`（`app.core.config`）が、ほかの部品と一緒に継承する。環境変数名は、分ける前と同じ。
"""
from pydantic import field_validator
from pydantic_settings import BaseSettings


class CrawlerSettings(BaseSettings):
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

    # OSV クローラー設定
    # 直近何日分の脆弱性を取得対象とするか（cutoff フィルター）
    OSV_DAYS: int = 30
    # OSV データの保持期間（日数）: この日数より古い modified レコードを定期削除する
    OSV_RETENTION_DAYS: int = 180

    # DEPSCAN: JST 0:10 = UTC 15:10（KEV→OSV の後段）
    DEPSCAN_CRON_HOUR_UTC: int = 15
    DEPSCAN_CRON_MINUTE_UTC: int = 10
    # DEPSCAN データの保持期間（日数）: 解決済み（resolved_at 設定済み）のまま
    # この日数を超えて経過したレコードのみ定期削除する（未解決レコードは対象外）
    DEPSCAN_RETENTION_DAYS: int = 180
    # OSV が依存に紐付けない KEV 勧告の候補（Issue #695）を探す、KEV 掲載日の範囲（日数）。
    # これより古い掲載は、通常の照合に反映済みのはずなので見ない
    UNMATCHED_KEV_WINDOW_DAYS: int = 90

    # 自アプリコード脆弱性診断（CODESCAN）設定
    # DEPSCAN の後段に配置: JST 0:40 = UTC 15:40
    CODESCAN_CRON_HOUR_UTC: int = 15
    CODESCAN_CRON_MINUTE_UTC: int = 40
    # CODESCAN データの保持期間（日数）: 解決済み（resolved_at 設定済み）のまま
    # この日数を超えて経過したレコードのみ定期削除する（未解決レコードは対象外）
    CODESCAN_RETENTION_DAYS: int = 180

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

    # DB のバックアップ（Issue #787）: 夜の収集で DB が起きている時間帯。JST 1:35 = UTC 16:35
    DB_BACKUP_CRON_HOUR_UTC: int = 16
    DB_BACKUP_CRON_MINUTE_UTC: int = 35

    # 登録済みユーザー（GITHUB_USERNAME以外）のリポジトリに対するDEPSCAN/CODESCAN/
    # DEPSOPSの定期実行時刻（UTC）。DEPSOPSの後段: JST 1:40 = UTC 16:40
    USER_CRAWL_CRON_HOUR_UTC: int = 16
    USER_CRAWL_CRON_MINUTE_UTC: int = 40

    @field_validator("UNMATCHED_KEV_WINDOW_DAYS")
    @classmethod
    def _validate_unmatched_kev_window_days(cls, value: int) -> int:
        """範囲は 1 日以上にする（0 や負数だと、候補を一件も探さない設定になる）。"""
        if value < 1:
            raise ValueError(f"UNMATCHED_KEV_WINDOW_DAYS は 1 以上で指定してください: {value}")
        return value
