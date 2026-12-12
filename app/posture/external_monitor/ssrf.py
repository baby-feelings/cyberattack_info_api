"""点検対象の安全確認（SSRF 対策）。

点検の対象 URL は、リポジトリの情報や設定から来るため、https 以外・IP アドレスの直接指定・
ホスト名が内部アドレス（プライベート・ループバック・リンクローカル等）に解決されるものは、
点検しない（`is_safe_target`）。ネットワークに触れるのは、名前解決（`resolve_host`）だけ。
"""
import ipaddress
import socket
from urllib.parse import urlsplit


def resolve_host(host: str) -> list[str] | None:
    """ホスト名を IP アドレスに解決する（解決できなければ None）。"""
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        return sorted({str(info[4][0]) for info in infos})
    except (socket.gaierror, UnicodeError):
        return None


def is_public_ip(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
        or ip.is_reserved or ip.is_unspecified
    )


def is_safe_target(url: str) -> bool:
    """点検してよい URL か（https・ホスト名あり・すべてのアドレスが公開アドレス）。"""
    parts = urlsplit(url)
    host = parts.hostname
    if parts.scheme != "https" or not host:
        return False
    try:
        ipaddress.ip_address(host)
        return False                       # IP アドレスの直接指定は、対象外
    except ValueError:
        pass
    addresses = resolve_host(host)
    if not addresses:
        return False
    return all(is_public_ip(a) for a in addresses)
