"""app.api_routers（公開するルーターの一覧）のテスト。"""
from app.api_routers import API_ROUTERS
from app.main import app


def test_every_listed_route_is_published_once():
    assert len(set(map(id, API_ROUTERS))) == len(API_ROUTERS)
    published = set(app.openapi()["paths"])
    listed = {
        route.path for router in API_ROUTERS for route in router.routes
        if getattr(route, "include_in_schema", False)
    }
    assert listed
    assert listed <= published
