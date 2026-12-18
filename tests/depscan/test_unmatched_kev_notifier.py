"""KEV 照合の候補の Slack 通知（Issue #695）のテスト。管理者にだけ送り、候補が無ければ送らない。"""
import os
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")

from app.core.notifications.base import DEFAULT_MAX_NOTIFIED_ITEMS  # noqa: E402
from app.depscan.scan.unmatched_kev import UnmatchedKevCandidate  # noqa: E402
from app.depscan.scan.unmatched_kev_notifier import (  # noqa: E402
    UnmatchedKevNotifier,
    notify_unmatched_kev,
)


def _cand(i=0, listed=True):
    return UnmatchedKevCandidate(
        cve_id=f"CVE-2026-{i:05d}", product="Vite", ecosystem="npm", package_name="vite",
        installed_version="8.3.4", repos=("u/a", "u/b"), version_listed=listed,
    )


def test_no_candidates_means_nothing_to_send():
    assert UnmatchedKevNotifier([]).has_content() is False


def test_message_lists_cve_package_version_and_repos():
    msg = UnmatchedKevNotifier([_cand(1)]).build_message()

    assert "CVE-2026-00001" in msg and "vite" in msg and "8.3.4" in msg
    assert "u/a" in msg and "u/b" in msg
    assert "要確認" in msg


def test_unknown_version_match_is_marked():
    listed = UnmatchedKevNotifier([_cand(1, listed=True)]).build_message()
    unknown = UnmatchedKevNotifier([_cand(1, listed=None)]).build_message()

    assert "版は不明" not in listed
    assert "版は不明" in unknown


def test_long_lists_are_cut_and_the_rest_is_counted():
    total = DEFAULT_MAX_NOTIFIED_ITEMS + 3
    msg = UnmatchedKevNotifier([_cand(i) for i in range(total)]).build_message()

    assert msg.count("CVE-2026-") == DEFAULT_MAX_NOTIFIED_ITEMS
    assert "…ほか 3件" in msg


def test_sent_only_to_the_admin_recipient():
    with patch(
        "app.depscan.scan.unmatched_kev_notifier.recipient_resolver.resolve_admin_recipient",
        return_value=["https://hooks.example/admin"],
    ):
        assert UnmatchedKevNotifier([_cand()]).default_recipients() == ["https://hooks.example/admin"]


def test_notify_helper_does_not_send_when_empty():
    with patch.object(UnmatchedKevNotifier, "send") as send:
        notify_unmatched_kev([])
        send.assert_not_called()
        notify_unmatched_kev([_cand()])
        send.assert_called_once()
