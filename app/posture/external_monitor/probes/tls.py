"""TLS 証明書の点検。"""
import socket
import ssl
import time

from app.posture.external_monitor.probes.fetch import TIMEOUT_SECONDS
from app.posture.external_monitor.probes.finding import ERROR, WARNING, finding

# 証明書の期限の通知しきい値（日）
TLS_WARN_DAYS = 30
TLS_ERROR_DAYS = 7


def check_tls(host: str, port: int = 443) -> tuple[int | None, list[dict[str, str]]]:
    """証明書の残り日数と、問題を返す。検証に失敗（期限切れ・不一致等）したら、ERROR を返す。"""
    context = ssl.create_default_context()
    # 古い TLS（1.0・1.1）は許可しない。最低版を明示して、既定値の変更に左右されないようにする
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT_SECONDS) as sock, \
                context.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert() or {}
    except ssl.SSLCertVerificationError as exc:
        message = f"TLS 証明書を検証できません: {exc.verify_message}"
        return None, [finding("tls-invalid", ERROR, message)]
    except (OSError, ssl.SSLError) as exc:
        return None, [finding("tls-unreachable", WARNING, f"TLS で接続できません: {exc}")]
    days_left = int((ssl.cert_time_to_seconds(str(cert["notAfter"])) - time.time()) // 86400)
    return days_left, evaluate_tls(days_left)


def evaluate_tls(days_left: int) -> list[dict[str, str]]:
    """証明書の残り日数から、問題を判定する。"""
    if days_left < 0:
        message = f"TLS 証明書の期限が切れています（{-days_left}日前）"
        return [finding("tls-expired", ERROR, message)]
    if days_left <= TLS_ERROR_DAYS:
        return [finding("tls-expiring", ERROR, f"TLS 証明書の期限が、あと{days_left}日です")]
    if days_left <= TLS_WARN_DAYS:
        return [finding("tls-expiring", WARNING, f"TLS 証明書の期限が、あと{days_left}日です")]
    return []
