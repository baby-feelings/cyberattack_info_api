"""Caddy のアクセスログ1行の解析と、探りアクセスの判定（純粋関数。DB・ファイルを読まない）。"""
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from http import HTTPStatus
from urllib.parse import unquote


class ProbeKind(StrEnum):
    """探りの種類（何を狙ったアクセスか）。"""

    SECRETS = "secrets"  # 環境変数・Git・認証情報などの設定ファイル
    WORDPRESS = "wordpress"
    ADMIN = "admin"  # DB の管理画面・管理や診断の入口
    SCRIPT = "script"  # 他の実行環境（PHP・ASP・JSP・CGI）
    BACKUP = "backup"  # バックアップ・ダンプの置き忘れ


# 無差別 bot の探りに多いパスの断片（小文字で照合する。標的型攻撃の検知ではない）。
# 上から順に、最初に当たった種類へ分類する。
# このアプリ自身のルート（/api・/auth・/mcp・/health・/metrics・/.well-known）には当たらない形にする
_PROBE_PATTERNS = tuple((kind, re.compile(p)) for kind, p in (
    (ProbeKind.SECRETS, r"(^|/)\.env"),
    (ProbeKind.SECRETS, r"(^|/)\.git(/|$)"),
    (ProbeKind.SECRETS, r"(^|/)\.(aws|ssh|svn|hg|npmrc|htaccess|htpasswd|ds_store)"),
    (ProbeKind.WORDPRESS, r"wp-(login|admin|content|includes|config)"),
    (ProbeKind.WORDPRESS, r"xmlrpc\.php"),
    (ProbeKind.ADMIN, r"phpmyadmin|/pma(/|$)|adminer"),
    (ProbeKind.ADMIN, r"/actuator(/|$)|/server-status|/solr/|/console(/|$)"),
    (ProbeKind.SCRIPT, r"/vendor/phpunit|/cgi-bin/|\.php$|\.asp$|\.aspx$|\.jsp$"),
    (ProbeKind.BACKUP, r"/(backup|dump|database)\.(sql|zip|tar|gz)$"),
    (ProbeKind.SECRETS, r"(^|/)credentials(\.json)?$"),
    (ProbeKind.SECRETS, r"(serviceaccount|firebase-adminsdk)[^/]{0,100}\.json$"),
    (ProbeKind.SECRETS, r"(^|/)\.(vscode|docker|kube|terraform|circleci)(/|$)"),
    (ProbeKind.SECRETS, r"(^|/)docker-compose\.ya?ml$"),
    # 下の階層の config.json は、正規のファイルがありうるので、直下だけにする
    (ProbeKind.SECRETS, r"^/config\.json$"),
    (ProbeKind.WORDPRESS, r"(^|/)wp-json(/|$)"),
    (ProbeKind.SCRIPT, r"(^|/)phpinfo"),
))

# 保存するパスの最大長（異常に長いパスで、DB が膨らまないように）
_MAX_PATH = 200
# 照合の前に、URL のエンコードを解く回数の上限
_MAX_DECODE = 2
# 照合するパスの最大長。長いパスは、先頭と末尾だけを照合する（照合の時間を、入力の長さで増やさない）
_MAX_MATCH = 4096
# 中身を返していないので、要確認にしないステータス
_NO_CONTENT_STATUSES = (HTTPStatus.OK, HTTPStatus.NO_CONTENT)


@dataclass(frozen=True)
class LogHit:
    """アクセスログの1件（集計に必要な項目だけ）。"""

    ts: datetime
    ip: str
    path: str
    status: int
    # サイトの判定（Grafana）と、ログイン失敗の集計に使う
    host: str = ""
    method: str = ""
    # 暗号化された接続（HTTPS）か。分からないときは True（要確認から外しすぎない）
    tls: bool = True

    @property
    def is_ok(self) -> bool:
        """200 を返したか（探りなら、中身が見えている可能性がある）。"""
        return self.status == HTTPStatus.OK

    @property
    def stored_path(self) -> str:
        """保存するパス（受け取ったままの形を、長さの上限で切る）。"""
        return self.path[:_MAX_PATH]

    def is_host(self, prefix: str) -> bool:
        """ホスト名が、指定の接頭辞で始まるか（サブドメインで分けたサイトの判定）。"""
        return self.host.lower().startswith(prefix.lower())

    def needs_review(self, grafana_prefix: str) -> bool:
        """200 以外の成功・転送で、中身が返った可能性を確かめたい応答か。

        HTTP から HTTPS への転送（308）と、Grafana のログイン画面への転送（302）は、除く。
        """
        if not HTTPStatus.OK <= self.status < HTTPStatus.BAD_REQUEST:
            return False
        if self.status in _NO_CONTENT_STATUSES:
            return False
        if self.status == HTTPStatus.PERMANENT_REDIRECT and not self.tls:
            return False
        return not (self.status == HTTPStatus.FOUND and self.is_host(grafana_prefix))


def _decoded(path: str) -> str:
    """URL のエンコードを解く（二重まで）。照合にだけ使い、保存はしない。"""
    for _ in range(_MAX_DECODE):
        path = unquote(path)
    return path


def _bounded(path: str) -> str:
    """照合する範囲。区切りの NUL は、先頭と末尾がつながって一致するのを防ぐ。"""
    if len(path) <= _MAX_MATCH:
        return path
    half = _MAX_MATCH // 2
    return f"{path[:half]}\0{path[-half:]}"


def probe_kind(path: str) -> ProbeKind | None:
    """探りの種類。探りアクセスに多い形でなければ None。"""
    lowered = _decoded(_bounded(path)).lower()
    return next((kind for kind, p in _PROBE_PATTERNS if p.search(lowered)), None)


def is_probe_path(path: str) -> bool:
    """パスが、探りアクセスに多い形か。"""
    return probe_kind(path) is not None


def parse_line(line: str) -> LogHit | None:
    """JSON の1行を `LogHit` にする。壊れた行・必要な項目が無い行は None（飛ばす）。

    クエリ文字列は、Caddy 側で消してあるが、ここでも落とす（二重の防御）。
    """
    try:
        rec = json.loads(line)
        request = rec["request"]
        ts, status = rec["ts"], rec["status"]
        ip, uri = request["remote_ip"], request["uri"]
    except (ValueError, KeyError, TypeError):
        return None
    if (
        not isinstance(rec, dict) or isinstance(ts, bool) or not isinstance(ts, int | float)
        or isinstance(status, bool) or not isinstance(status, int)
        or not isinstance(ip, str) or not isinstance(uri, str) or not ip
    ):
        return None
    # 長さの上限は、照合のあと（保存するとき）にかける
    path = uri.split("?", 1)[0]
    return LogHit(
        ts=datetime.fromtimestamp(ts, tz=UTC), ip=ip, path=path, status=status,
        # 無くても数えられるよう、必須にしない
        host=str(request.get("host", "")), method=str(request.get("method", "")),
        tls="tls" in request,
    )
