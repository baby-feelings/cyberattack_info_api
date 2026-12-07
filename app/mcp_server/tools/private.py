"""非公開情報（DEPSCAN / CODESCAN）を参照する MCP ツール。

admin（API_KEY）か、GitHub ログインで発行した MCP トークンを持つ user だけが使える。
user には REST が本人所有リポジトリのみに絞り、`RestGateway` が応答を再検証する（fail closed）。
"""
from typing import Any

from mcp.server.fastmcp import Context, FastMCP

from app.mcp_server.gateway import RestGateway


def _register_depscan(mcp: FastMCP) -> None:
    """依存ライブラリ（DEPSCAN）のツールを登録する。"""

    @mcp.tool()
    async def list_depscan_findings(
        ctx: Context,
        repo: str | None = None,
        severity: str | None = None,
        ecosystem: str | None = None,
        resolved: bool = False,
        page: int = 1,
        per_page: int = 20,
    ) -> dict[str, Any]:
        """自分のリポジトリで検知された、依存ライブラリの脆弱性（DEPSCAN）を返す。

        repo は "owner/repo"。resolved=False は未解決のみ。MCP トークンが必要。
        各検知の is_malicious=true は、悪意あるパッケージ（OSV の MAL-*）。
        脆弱性ではなくマルウェアで、対応は更新ではなく削除と認証情報の再発行。
        exception は、有効な例外（受容・誤検知・
        影響なし。理由・期限つき）。例外にした検知は、get_depscan_stats の件数から外れている。
        """
        return await RestGateway(ctx).get("/api/depscan", {
            "repo": repo, "severity": severity, "ecosystem": ecosystem,
            "resolved": resolved, "page": page, "per_page": per_page,
        }, private=True)

    @mcp.tool()
    async def search_dependencies(
        ctx: Context,
        package: str | None = None,
        version: str | None = None,
        ecosystem: str | None = None,
        repo: str | None = None,
        vulnerable: bool | None = None,
        page: int = 1,
        per_page: int = 20,
    ) -> dict[str, Any]:
        """自分のどのリポジトリが、どの依存パッケージのどの版を使っているかを検索する。

        新しい脆弱性の影響範囲の確認や、リポジトリごとの依存の一覧に使う。package は部分一致、
        version は完全一致、ecosystem は PyPI / npm / Pub など、repo は "owner/repo"、
        vulnerable=True は未解決の検知がある依存のみ。各結果の open_vulnerabilities は、
        その版に対する未解決の検知件数。MCP トークンが必要。
        """
        return await RestGateway(ctx).get("/api/depscan/dependencies", {
            "package": package, "version": version, "ecosystem": ecosystem, "repo": repo,
            "vulnerable": vulnerable, "page": page, "per_page": per_page,
        }, private=True)

    @mcp.tool()
    async def get_depscan_stats(ctx: Context) -> dict[str, Any]:
        """自分のリポジトリの、未解決の依存ライブラリ脆弱性の件数（リポジトリ別・重要度別）。"""
        return await RestGateway(ctx).get("/api/depscan/stats", private=True)



def _register_codescan(mcp: FastMCP) -> None:
    """コード・設定（CODESCAN）のツールを登録する。"""
    @mcp.tool()
    async def list_codescan_findings(
        ctx: Context,
        repo: str | None = None,
        severity: str | None = None,
        min_cvss: float | None = None,
        resolved: bool = False,
        page: int = 1,
        per_page: int = 20,
    ) -> dict[str, Any]:
        """自分のリポジトリで検知された、コード・設定の問題（CODESCAN）を返す。

        各検知の tool は、semgrep（コードのパターン）・gitleaks（シークレット）・
        zizmor（GitHub Actions のワークフローの設定）・
        iac（Firebase のルール・Dockerfile・docker-compose の設定）。
        repo は "owner/repo"、resolved=False は未解決のみ、min_cvss は CVSS の下限（zizmor・iac には
        CVSS が付かない）。exception は、有効な例外。MCP トークンが必要。
        """
        return await RestGateway(ctx).get("/api/codescan", {
            "repo": repo, "severity": severity, "min_cvss": min_cvss,
            "resolved": resolved, "page": page, "per_page": per_page,
        }, private=True)

    @mcp.tool()
    async def get_codescan_stats(ctx: Context) -> dict[str, Any]:
        """自分のリポジトリの、未解決のコード脆弱性の件数（リポジトリ別・重要度別）。"""
        return await RestGateway(ctx).get("/api/codescan/stats", private=True)


def register(mcp: FastMCP) -> None:
    """非公開情報のツールを登録する（読み取り専用の GET のみ）。"""
    _register_depscan(mcp)
    _register_codescan(mcp)
