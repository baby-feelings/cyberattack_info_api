"""通知の「…ほか N件」の行（`overflow_lines`）のテスト。"""
from app.core.notifications.base import overflow_lines


def test_returns_remaining_count_line_when_items_overflow() -> None:
    assert overflow_lines(13, 10) == ["…ほか 3件"]


def test_returns_empty_when_everything_was_shown() -> None:
    assert overflow_lines(10, 10) == []
    assert overflow_lines(3, 10) == []
    assert overflow_lines(0, 10) == []
