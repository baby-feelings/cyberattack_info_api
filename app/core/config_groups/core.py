"""基本の設定（DB・API キー・実行環境・ダッシュボードの URL・Slack・メトリクス）。

`Settings`（`app.core.config`）が、ほかの部品と一緒に継承する。環境変数名は、分ける前と同じ。
"""
from pydantic_settings import BaseSettings

# 開発用のダッシュボード（Vite の既定ポート）のオリジン
VITE_DEV_ORIGIN = "http://localhost:5173"


class CoreSettings(BaseSettings):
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

    # Slack 通知用 Webhook URL（未設定時は通知をスキップ）
    SLACK_WEBHOOK_URL: str = ""

    # ダッシュボードのURL（末尾スラッシュなし）。Slack通知・GitHub Issue のリンクと、
    # CORS で許可するオリジン（本番）、GitHub ログイン後のリダイレクト先に使う。
    # 既定は、開発用のダッシュボード（Vite）。本番は `.env.production` で必ず指定する
    # （localhost のままだと、起動時に失敗する）。ダッシュボードのドメインを変えたら、ここを変える
    DASHBOARD_URL: str = VITE_DEV_ORIGIN

    # 運用監視（Prometheus）用のメトリクスエンドポイント保護キー。
    # 未設定時は /metrics 自体を無効化する（他の外部連携機能と同じ opt-in パターン）
    METRICS_API_KEY: str = ""
