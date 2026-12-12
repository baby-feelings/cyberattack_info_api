"""Caddy のアクセスログ1行の解析と、探りアクセスの判定（純粋関数。DB・ファイルを読まない）。"""
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime

# 無差別 bot の探りに多いパスの断片（小文字で照合する。標的型攻撃の検知ではない）。
# このアプリ自身のルート（/api・/auth・/mcp・/health・/metrics・/.well-known）には当たらない形にする
_PROBE_PATTERNS = tuple(re.compile(p) for p in (
    r"(^|/)\.env",                          # 環境変数ファイル
    r"(^|/)\.git(/|$)",                     # Git のメタデータ
    r"(^|/)\.(aws|ssh|svn|hg|npmrc|htaccess|htpasswd|ds_store)",  # 認証情報・設定
    r"wp-(login|admin|content|includes|config)", r"xmlrpc\.php",  # WordPress
    r"phpmyadmin|/pma(/|$)|adminer",        # DB の管理画面
    r"/vendor/phpunit", r"/cgi-bin/", r"\.php$", r"\.asp$|\.aspx$|\.jsp$",  # 他の実行環境
    r"/actuator(/|$)", r"/server-status", r"/solr/", r"/console(/|$)",  # 管理・診断の入口
    r"/(backup|dump|database)\.(sql|zip|tar|gz)$",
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


def is_probe_path(path: str) -> bool:
    """パスが、探りアクセスに多い形か。"""
    lowered = path.lower()
    return any(p.search(lowered) for p in _PROBE_PATTERNS)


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
    return LogHit(ts=datetime.fromtimestamp(ts, tz=UTC), ip=ip, path=path, status=status)
