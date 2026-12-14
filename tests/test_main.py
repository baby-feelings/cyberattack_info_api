"""app.main（アプリ全体）のテスト。
ヘルスチェック・ルートエンドポイントを検証する。
"""
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event
from sqlalchemy.engine import Engine

from app.core.config import settings
from app.core.database import get_db
from app.main import app
from tests.conftest import TEST_API_KEY


@pytest.fixture
def sql_statements():
    """テスト中に実行された SQL を記録する（全エンジン対象）。
    /health が DB に触れないことの確認に使う。"""
    statements: list[str] = []

    def record(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    event.listen(Engine, "before_cursor_execute", record)
    yield statements
    event.remove(Engine, "before_cursor_execute", record)


def test_health_check(client: TestClient):
    """GET /health が 200 を返し、DB を確認していないこと（db_connected が null）を確認する。"""
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "environment": settings.ENVIRONMENT,
        "db_connected": None,
    }


def test_health_check_does_not_query_db(client: TestClient, sql_statements: list[str]):
    """GET /health は SQL を 1 つも実行しない（Neon を起こし続けないため。#687）。"""
    sql_statements.clear()  # アプリの準備で実行された分を除く
    for _ in range(3):
        assert client.get("/health").status_code == 200
    assert sql_statements == []


# ── /health/db（DB を確認する深いチェック。ダッシュボードの「DB 接続」用。#687） ──


def test_health_db_ok(client: TestClient):
    """API キーつきなら、DB に接続できて db_connected が true になる。"""
    response = client.get("/health/db", headers={"X-API-KEY": TEST_API_KEY})
    assert response.status_code == 200
    assert response.json() == {"db_connected": True}


def test_health_db_requires_api_key_and_does_not_query_db(
    client: TestClient, sql_statements: list[str]
):
    """キーが無い・違うときは 403。DB には触れない（ボットの巡回で Neon が起きないように）。"""
    sql_statements.clear()
    assert client.get("/health/db").status_code == 403
    assert client.get("/health/db", headers={"X-API-KEY": "wrong"}).status_code == 403
    assert sql_statements == []


def test_health_db_error_returns_false(client: TestClient):
    """DB に接続できないときは、500 にせず、200 で db_connected を false にする。"""

    def failing_get_db():
        db = MagicMock()
        db.execute.side_effect = Exception("DB connection failed")
        yield db

    app.dependency_overrides[get_db] = failing_get_db
    response = client.get("/health/db", headers={"X-API-KEY": TEST_API_KEY})
    assert response.status_code == 200
    assert response.json() == {"db_connected": False}


def test_root(client: TestClient):
    """GET / が API 情報を返すことを確認する。"""
    response = client.get("/")
    assert response.status_code == 200
    assert "Cyberattack Info API" in response.json()["name"]


def test_cors_preflight_allows_put_and_delete(client: TestClient):
    """CORSプリフライト（OPTIONS）がPUT/DELETEを許可すること（Issue #227の回帰防止）。

    /auth/notification-settings はPUT/DELETEを使うが、CORSミドルウェアの
    allow_methodsにGET/POSTしか含まれておらずブラウザから呼び出せない不具合が
    実際に本番で発生した。
    """
    response = client.options(
        "/auth/notification-settings",
        headers={
            "Origin": "https://cyberattackinfoapi.vercel.app",
            "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )
    assert response.status_code == 200
    allowed_methods = response.headers["access-control-allow-methods"]
    assert "PUT" in allowed_methods
    assert "DELETE" in allowed_methods
