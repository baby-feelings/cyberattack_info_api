"""DEPSCAN のルーターの URL・メソッド・タグ・operationId を固定するテスト。

`app/depscan/api/router.py` を、一覧・統計・資産コンテキスト・SBOM のルーターに分けても、
外から見える API（OpenAPI の定義）が変わらないことを守る。operationId は関数名とパスから決まるため、
関数名を変えていないことの確認にもなる。
"""
import os

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("GITHUB_USERNAME", "test-github-user")

from app.main import app  # noqa: E402

# (パス, メソッド, タグ, operationId)
EXPECTED_DEPSCAN_OPERATIONS = [
    ("/admin/depscan-crawl", "POST", ("admin",),
     "trigger_depscan_crawl_admin_depscan_crawl_post"),
    ("/admin/depscan/assets/{owner}/{repo}", "PUT", ("admin",),
     "set_asset_context_admin_depscan_assets__owner___repo__put"),
    ("/api/depscan", "GET", ("depscan",), "list_depscan_api_depscan_get"),
    ("/api/depscan/assets", "GET", ("depscan",), "list_asset_contexts_api_depscan_assets_get"),
    ("/api/depscan/dependencies", "GET", ("depscan",),
     "search_repo_dependencies_api_depscan_dependencies_get"),
    ("/api/depscan/dependencies/repos", "GET", ("depscan",),
     "list_dependency_repos_api_depscan_dependencies_repos_get"),
    ("/api/depscan/export", "GET", ("depscan",), "export_depscan_sbom_api_depscan_export_get"),
    ("/api/depscan/stats", "GET", ("depscan",), "get_depscan_stats_api_depscan_stats_get"),
]


def _depscan_operations() -> list[tuple[str, str, tuple[str, ...], str]]:
    paths = app.openapi()["paths"]
    return [
        (path, method.upper(), tuple(op.get("tags", [])), op.get("operationId"))
        for path in sorted(paths) if "depscan" in path
        for method, op in sorted(paths[path].items())
    ]


def test_depscan_openapi_operations_are_unchanged():
    assert _depscan_operations() == EXPECTED_DEPSCAN_OPERATIONS
