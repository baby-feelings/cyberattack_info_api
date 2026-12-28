"""FastAPI アプリケーション本体。
アプリ起動時にDBテーブルを作成し、APScheduler でクローラーを定期実行する。

/admin/* の手動トリガーエンドポイントは各ドメインの router.py（admin_router）に定義する。
本ファイルは include_router 呼び出しと lifespan・スケジューラ配線に専念する。
"""
import logging
import logging.config
from contextlib import asynccontextmanager

from apscheduler.schedulers.background import BackgroundScheduler
from fastapi import Depends, FastAPI, Security
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api_routers import API_ROUTERS
from app.auth.api_key import API_KEY_HEADER, require_public_api_key
from app.core.config import settings
from app.core.config_groups.core import VITE_DEV_ORIGIN
from app.core.database import Base, engine, get_db
from app.core.net.api_docs import docs_urls, root_info
from app.core.net.http_metrics import HttpMetricsMiddleware
from app.core.net.log_redaction import install_url_token_redaction
from app.core.net.rate_limit import RateLimitMiddleware
from app.core.net.security_headers import SecurityHeadersMiddleware
from app.core.schemas import DbHealthResponse, HealthResponse
from app.jobs.domain_metrics import DomainMetricsCollector
from app.jobs.scheduler_jobs import build_scheduled_jobs, register_jobs
from app.mcp_server.oauth.routes import mount_oauth_routes
from app.mcp_server.server import McpServer
from app.posture.access_probe.metrics import AttackMetricsCollector
from app.posture.audit.recorder import AuditMiddleware

# ──────────────────────────────────────────────
# ロギング設定（標準出力に JSON 風ログを出力）
# ──────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
# 通信ライブラリが記録する URL の一時トークンを、ログに残さない
install_url_token_redaction()
logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────
# APScheduler（バックグラウンドスケジューラ）
# ──────────────────────────────────────────────
scheduler = BackgroundScheduler()

# AI エージェント向けのリモート MCP サーバー（/mcp）。lifespan の起動・終了と組み合わせて使う
mcp_server = McpServer()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """アプリの起動・終了時に実行するライフサイクル処理。"""
    # ── 起動処理 ──
    logger.info("Starting Cyberattack Info API (env=%s)", settings.ENVIRONMENT)

    # DB テーブルを自動作成（存在しない場合のみ）
    Base.metadata.create_all(bind=engine)
    logger.info("Database tables created/verified")

    register_jobs(scheduler, build_scheduled_jobs())

    # MCP サーバー（Streamable HTTP）のセッションマネージャーを起動
    async with mcp_server.lifespan():
        yield  # アプリ実行中

    # ── 終了処理 ──
    scheduler.shutdown(wait=False)
    logger.info("Scheduler stopped")


# ──────────────────────────────────────────────
# FastAPI アプリ構築
# ──────────────────────────────────────────────
app = FastAPI(
    title="Cyberattack Info API",
    description=(
        "CISA KEV（Known Exploited Vulnerabilities）カタログを定期収集し、"
        "REST API として配信するプラットフォーム。"
        "Claude Code や CI/CD ツールからの利用に最適化。"
    ),
    version="1.0.0",
    lifespan=lifespan,
    # 本番は、Swagger・ReDoc・OpenAPI 仕様（/openapi.json）を、すべて公開しない
    # （core/net/api_docs.py）
    **docs_urls(settings.ENVIRONMENT),
)

# 開発時だけ許可する、ローカルのダッシュボード（Vite・Next.js の既定ポート）のオリジン
_DEV_CORS_ORIGINS = [VITE_DEV_ORIGIN, "http://localhost:3000"]

# CORS 設定（本番はダッシュボードドメインのみ許可、開発時は localhost も許可）
_dashboard_origin = settings.DASHBOARD_URL.rstrip("/")
_cors_origins = (
    [_dashboard_origin, *_DEV_CORS_ORIGINS]
    if settings.ENVIRONMENT != "production"
    else [_dashboard_origin]
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    # PUT/DELETE: /auth/notification-settings（Issue #227、Slack Webhook登録・解除）用
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=[API_KEY_HEADER, "Authorization", "Content-Type"],
)
# セキュリティヘッダー（nosniff 等）を全レスポンスへ付与（OWASP ZAP の指摘対応）
app.add_middleware(SecurityHeadersMiddleware)
# 監査ログ（管理操作・認証の失敗）→ レート制限の順（あとに足したものが、外側で先に動く）。
# 制限で拒否したリクエストも、監査ログに残るよう、レート制限を、監査の内側に置く
app.add_middleware(RateLimitMiddleware)
app.add_middleware(AuditMiddleware)
# HTTP の運用監視指標（5xx・処理時間）。最も外側に置き、拒否（429）も含めて数える
app.add_middleware(HttpMetricsMiddleware)

# ルーター登録（一覧は api_routers.py）
for _router in API_ROUTERS:
    app.include_router(_router)
DomainMetricsCollector.register()  # DB から求める指標（/metrics に載る）
AttackMetricsCollector.register()  # アクセスログから求める、攻撃試行の指標（DB は使わない）
# リモート MCP サーバー（POST /mcp。認証は McpAuthMiddleware）
mcp_server.mount(app)
# OAuth 2.1 の認可サーバー（MCP_OAUTH_ISSUER 設定時のみ。未設定なら何も公開しない）
mount_oauth_routes(app)


# ──────────────────────────────────────────────
# ヘルスチェックエンドポイント（認証不要）
# ──────────────────────────────────────────────
@app.get("/health", response_model=HealthResponse, tags=["system"])
def health_check() -> HealthResponse:
    """サービスの稼働状態を返す、浅いチェック（死活監視用）。DB には触れない。

    以前は SELECT 1 で DB 接続も確認していたが、監視が約 5 分ごとに呼ぶため、Neon（無活動 5 分で
    停止する）が一度も寝ず、無料枠の compute を使い切りそうになった（#687）。
    そのため DB を確認せず、db_connected は null（未確認）を返す。DB を使う確認は、
    DB を読む API（例: /api/vulnerabilities/recent）で行う。
    """
    return HealthResponse(
        status="ok",
        environment=settings.ENVIRONMENT,
        db_connected=None,
    )


@app.get(
    "/health/db",
    response_model=DbHealthResponse,
    tags=["system"],
    dependencies=[Security(require_public_api_key)],
)
def health_db_check(db: Session = Depends(get_db)) -> DbHealthResponse:
    """DB に接続できるかを確認する、深いチェック（ダッシュボードの「DB 接続」用。#687）。

    確認のたびに DB（Neon）を起こすため、監視（約 5 分ごと）には使わず、人が画面を開いたときだけ
    呼ぶ。キーが無い呼び出し（ボットの巡回など）は、DB に届く前に 403 で止める。
    接続できなくても 500 にはせず、200 で db_connected=false を返す（画面に状態を表示するため）。
    """
    try:
        db.execute(text("SELECT 1"))
        return DbHealthResponse(db_connected=True)
    except Exception as exc:  # noqa: BLE001 - 接続失敗の原因は問わず、false として返す
        logger.error("Health check DB error: %s", type(exc).__name__)
        return DbHealthResponse(db_connected=False)


@app.get("/", tags=["system"])
def root():
    """ルートエンドポイント（API 情報を返す）。"""
    return root_info(settings.ENVIRONMENT)
