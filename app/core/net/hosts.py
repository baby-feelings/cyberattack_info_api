"""ホスト名の判定（ループバック）。

次の 3 か所が、同じ定義を使う。
- 開発用の URL が本番に残っていないかの確認（`config`）
- OAuth の redirect_uri の検証（`oauth/clients`）
- Docker Compose の公開ポートの診断（`codescan/iac_rules/compose`）
"""

# 自分自身を指すホスト名（IPv6 は、URL の中の `[::1]` ではなく、角括弧なしの `::1`）
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def is_loopback_host(host: str) -> bool:
    """ホストがループバックか。URL の中の `[::1]`（角括弧つき）も同じものとして扱う。"""
    return host.strip("[]") in LOOPBACK_HOSTS
