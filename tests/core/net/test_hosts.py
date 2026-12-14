"""ループバックのホスト判定（`app.core.net.hosts`）のテスト。"""
import pytest

from app.core.net.hosts import LOOPBACK_HOSTS, is_loopback_host


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "::1", "[::1]"])
def test_loopback_hosts_are_recognized(host: str) -> None:
    # IPv6 は、URL の中の `[::1]` の書き方も、`::1` の書き方も、同じものとして扱う
    assert is_loopback_host(host)


@pytest.mark.parametrize(
    "host", ["example.com", "127.0.0.2", "0.0.0.0", "", "localhost.example.com"],
)
def test_non_loopback_hosts_are_rejected(host: str) -> None:
    assert not is_loopback_host(host)


def test_loopback_hosts_constant_is_immutable() -> None:
    # 他の場所から書き換えられないこと（誤って足してしまうと、判定が緩くなるため）
    assert isinstance(LOOPBACK_HOSTS, frozenset)
    assert {"localhost", "127.0.0.1", "::1"} == LOOPBACK_HOSTS
