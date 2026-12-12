"""ヘッダー名・値の定数の特性テスト（直書きの重複をなくす）。"""
from app.auth.api_key import API_KEY_HEADER
from app.core.github.api import GITHUB_ACCEPT, github_headers
from app.main import app


def test_header_constants_keep_their_wire_values():
    assert API_KEY_HEADER == "X-API-KEY"
    assert GITHUB_ACCEPT == "application/vnd.github+json"


def test_github_headers_use_the_shared_accept_value():
    assert github_headers("t")["Accept"] == GITHUB_ACCEPT


def test_cors_allows_the_api_key_header():
    cors = next(m for m in app.user_middleware if m.cls.__name__ == "CORSMiddleware")
    assert API_KEY_HEADER in cors.kwargs["allow_headers"]
