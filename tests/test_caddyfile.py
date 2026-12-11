"""deploy/Caddyfile の、探りパスの 404 設定（Issue #629）が、消えたり壊れたりしないことの検査

Caddy を起動せずに、設定ファイルの文字列を読む（実機での確認は、Caddy 2.11.9 で済み）。
消えると、探りが、アプリまで届く（攻撃試行の集計は変わらないが、露出が増える）ため、
CI で気づけるようにする。
"""
import re
from pathlib import Path

CADDYFILE = Path(__file__).resolve().parents[1] / "deploy" / "Caddyfile"


def _api_site_block() -> str:
    """API のサイトブロック（`{$BACKEND_DOMAIN} ... { ... }`）の中身だけを返す。"""
    text = CADDYFILE.read_text(encoding="utf-8")
    # 先頭行は `{$BACKEND_DOMAIN} {$BACKEND_DOMAIN_ALIAS:} {`（`{` を含む）。
    # 行末の `{` から、次の行頭の `}` までを取る
    pattern = r"^\{\$BACKEND_DOMAIN\}[^\n]*\{\n(.*?)\n\}"
    match = re.search(pattern, text.replace("\r\n", "\n"), re.S | re.M)
    assert match, "API のサイトブロックが見つからない"
    return match.group(1)


def _probe_paths() -> list[str]:
    block = _api_site_block()
    match = re.search(r"^\s*@probes path (.+)$", block, re.M)
    assert match, "@probes のパスのマッチャーが無い"
    return match.group(1).split()


class TestProbeBlocking:
    def test_probe_matcher_responds_404(self):
        # 403 や接続断ではなく 404（アクセスログに残り、集計の分類も変わらない）
        assert re.search(r"^\s*respond @probes 404\s*$", _api_site_block(), re.M)

    def test_probe_rule_comes_before_reverse_proxy(self):
        # reverse_proxy より後ろだと、先に一致してアプリへ渡ってしまう
        block = _api_site_block()
        assert block.index("respond @probes 404") < block.index("reverse_proxy api-prod:8000")

    def test_covers_the_observed_probe_paths(self):
        paths = _probe_paths()
        for needed in ("/.env*", "/.git/*", "/wp-login.php", "/wp-content/*", "/xmlrpc.php"):
            assert needed in paths, f"{needed} が探りパスに無い"

    def test_does_not_block_acme_or_real_paths(self):
        # /.well-known/（証明書の更新）と、API・ダッシュボードのパスを、巻き込まない
        for path in _probe_paths():
            assert not path.startswith("/.well-known"), "ACME の経路を塞ぐ"
            prefix = path.rstrip("*").rstrip("/")
            assert prefix, f"{path} は、すべてのパスに一致する"
            for real in ("/health", "/api/vulnerabilities", "/mcp", "/oauth/token", "/docs"):
                assert not real.startswith(prefix), f"{path} が {real} を塞ぐ"
