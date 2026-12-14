"""app.main（アプリ全体）のテスト。
ヘルスチェック・ルートエンドポイントを検証する。
"""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event
from sqlalchemy.engine import Engine

from app.core.config import settings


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
