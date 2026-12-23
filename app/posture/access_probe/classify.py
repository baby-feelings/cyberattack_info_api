"""Caddy のアクセスログ1行の解析と、探りアクセスの判定（純粋関数。DB・ファイルを読まない）。"""
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from http import HTTPStatus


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
))

# 保存するパスの最大長（異常に長いパスで、DB が膨らまないように）
_MAX_PATH = 200


@dataclass(frozen=True)
class LogHit:
    """アクセスログの1件（集計に必要な項目だけ）。"""

    ts: datetime
    ip: str
    path: str
    status: int
    # 日別の集計では使わない（Grafana 用の、サイト別・ログイン失敗の集計に使う）
    host: str = ""
    method: str = ""

    @property
    def is_ok(self) -> bool:
        """200 を返したか（探りなら、中身が見えている可能性がある）。"""
        return self.status == HTTPStatus.OK


def probe_kind(path: str) -> ProbeKind | None:
    """探りの種類。探りアクセスに多い形でなければ None。"""
    lowered = path.lower()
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
    path = uri.split("?", 1)[0][:_MAX_PATH]
    return LogHit(
        ts=datetime.fromtimestamp(ts, tz=UTC), ip=ip, path=path, status=status,
        # 無くても数えられるよう、必須にしない
        host=str(request.get("host", "")), method=str(request.get("method", "")),
    )
