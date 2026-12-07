"""Webhook の送信先 URL の扱い（表示用の無害化・変化の検知用の指紋・安全性の判定。純粋な関数）。

送信先の URL には、シークレット（認証情報・クエリ・Slack 等のパス）が含まれるため、
保存・表示・通知には、`sanitize_url`（ホストだけ）と `url_fingerprint`（ハッシュ）だけを使う。
"""
import hashlib
from typing import Any
from urllib.parse import urlsplit, urlunsplit


def sanitize_url(url: str) -> str:
    """URL を、スキームとホスト（とポート）だけにする（表示・保存・通知用）。

    Webhook の送信先の URL には、シークレットが、認証情報（`user:pass@`）・クエリ・**パス**
    （Slack の `/services/T…/B…/xxxx` など）として含まれる。ホスト以外は、残さない。
    """
    parts = urlsplit(url)
    host = parts.hostname or ""
    netloc = f"{host}:{parts.port}" if parts.port else host
    return urlunsplit((parts.scheme, netloc, "", "", ""))


def url_fingerprint(url: str) -> str:
    """URL 全体の短いハッシュ（変化の検知用。元の URL は復元できない）。

    ホストだけでは、同じホストのまま送信先（パス）が差し替えられても、気づけないため。
    """
    return hashlib.sha256(url.encode("utf-8")).hexdigest()[:8]


def hook_url(hook: dict[str, Any]) -> str:
    """Webhook の送信先。GitHub の応答では `config.url`（互換のため、直下の `url` も見る）。"""
    return str((hook.get("config") or {}).get("url") or hook.get("url") or "")


def is_insecure_hook(hook: dict[str, Any]) -> bool:
    """暗号化されていない送信先（http）、または SSL 検証を無効にした Webhook か。"""
    config = hook.get("config") or {}
    insecure_ssl = config.get("insecure_ssl", hook.get("insecure_ssl"))
    return hook_url(hook).lower().startswith("http://") or str(insecure_ssl) == "1"
