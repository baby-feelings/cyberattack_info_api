"""pytest 共通フィクスチャ。
テスト用 DB と FastAPI テストクライアントを提供する。
DB は既定でファイルベース SQLite。環境変数 DATABASE_URL で PostgreSQL にも切り替えられる。
各テスト間のデータ汚染を防ぐため、テスト毎にテーブルのデータを消去する。
CI は本番と同じ PostgreSQL で実行する（SQLite は文字数の上限などを検査しないため、
本番でだけ起きる不具合を見逃す）。
"""
import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

# テスト用環境変数を設定（app モジュールのインポート前に行う必要がある）
os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")
# 通知のリンク・CORS のテストが、本番のダッシュボードの URL を前提にする（設定の既定は localhost）
os.environ.setdefault("DASHBOARD_URL", "https://cyberattackinfoapi.vercel.app")
# レート制限は、テストでは無効にする（多数のリクエストで、制限に掛からないように）。
# 制限そのものは、tests/core/test_rate_limit.py が、専用のアプリで検証する
os.environ.setdefault("RATE_LIMIT_ENABLED", "false")
os.environ.setdefault("GITHUB_USERNAME", "test-github-user")
os.environ.setdefault("SESSION_SECRET_KEY", "test-session-secret-key-for-pytest")
# UserAccount.github_access_token_encrypted の暗号化に使うFernet鍵（テスト固定値）
os.environ.setdefault("TOKEN_ENCRYPTION_KEY", "c0eGxtqQBhGVNn9Fews4q_WLHX0gkNbLg0MbuS_bUIc=")

from app.core.database import Base, get_db  # noqa: E402
from app.main import app  # noqa: E402

# ── テスト用 DB ────────────────────────────────────────────────
# 上の setdefault で、未指定のときは SQLite になる。PostgreSQL のときは接続の追加引数は不要
TEST_DATABASE_URL = os.environ["DATABASE_URL"]
IS_SQLITE = TEST_DATABASE_URL.startswith("sqlite")
test_engine = create_engine(
    TEST_DATABASE_URL,
    connect_args={"check_same_thread": False} if IS_SQLITE else {},
)
TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


@pytest.fixture(scope="session", autouse=True)
def setup_test_db():
    """テストセッション開始時にテーブルを作成し、終了時に削除する。"""
    Base.metadata.create_all(bind=test_engine)
    yield
    Base.metadata.drop_all(bind=test_engine)
    # エンジンの接続を全て閉じてからファイルを削除（Windows のファイルロック対策）
    test_engine.dispose()
    try:
        if IS_SQLITE and os.path.exists("test.db"):
            os.remove("test.db")
    except OSError:
        pass  # ファイルロックが残っている場合は無視（CI の Linux 環境では発生しない）


@pytest.fixture(autouse=True)
def clean_db():
    """各テスト実行前にテーブルのデータをクリアし、テスト間のデータ汚染を防ぐ。"""
    yield
    # テスト終了後にテーブルを truncate（SQLite では DELETE を使用）
    with test_engine.connect() as conn:
        conn.execute(text("DELETE FROM crawler_logs"))
        conn.execute(text("DELETE FROM osv_vulnerabilities"))
        conn.execute(text("DELETE FROM vulnerabilities"))
        conn.execute(text("DELETE FROM dependency_findings"))
        conn.execute(text("DELETE FROM repo_dependencies"))
        conn.execute(text("DELETE FROM repo_runtimes"))
        conn.execute(text("DELETE FROM runtime_releases"))
        conn.execute(text("DELETE FROM repo_images"))
        conn.execute(text("DELETE FROM running_image_reports"))
        conn.execute(text("DELETE FROM runtime_alerts"))
        conn.execute(text("DELETE FROM repo_asset_contexts"))
        conn.execute(text("DELETE FROM depscan_user_scans"))
        conn.execute(text("DELETE FROM dependabot_pr_logs"))
        conn.execute(text("DELETE FROM code_findings"))
        conn.execute(text("DELETE FROM finding_exceptions"))
        conn.execute(text("DELETE FROM github_alerts"))
        conn.execute(text("DELETE FROM github_alert_sources"))
        conn.execute(text("DELETE FROM repo_audits"))
        conn.execute(text("DELETE FROM site_checks"))
        conn.execute(text("DELETE FROM commit_watch_states"))
        conn.execute(text("DELETE FROM access_probe_daily"))
        conn.execute(text("DELETE FROM audit_logs"))
        conn.execute(text("DELETE FROM user_accounts"))
        conn.execute(text("DELETE FROM mcp_tokens"))
        conn.execute(text("DELETE FROM oauth_authorizations"))
        conn.execute(text("DELETE FROM oauth_refresh_tokens"))
        conn.execute(text("DELETE FROM oauth_clients"))
        conn.commit()


@pytest.fixture
def db_session():
    """各テスト用の DB セッション。"""
    session = TestSessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def client(db_session):
    """FastAPI テストクライアント。
    本番 DB の代わりにテスト用 DB セッションを注入する。
    """
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c
    app.dependency_overrides.clear()


# テスト用 API キー
TEST_API_KEY = "test-api-key-for-pytest"
