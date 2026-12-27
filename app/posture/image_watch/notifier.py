"""要更新・監視できないイメージの Slack 通知（管理者だけに、1 通にまとめて送る）。"""
from collections.abc import Callable

from app.core.notifications import recipients as recipient_resolver
from app.core.notifications.base import (
    CRAWLER_LABELS,
    DEFAULT_MAX_NOTIFIED_ITEMS,
    Notifier,
    overflow_lines,
)
from app.core.notifications.dashboard_links import DEPS_IMAGES
from app.core.notifications.slack import escape_mrkdwn, truncate_for_slack
from app.core.types import CrawlerType
from app.posture.image_watch.models import RepoImage, RunningState


def _outdated_line(row: RepoImage) -> str:
    return (
        f"• `{row.repo_full_name}` {row.image} {row.tag} → *{row.recommended_version}*"
        f"（{row.fix_summary}）\n  {row.release_url}"
    )


def _unmonitored_line(row: RepoImage) -> str:
    return f"• `{row.repo_full_name}` {row.image}:{row.tag}"


class ImageWatchNotifier(Notifier):
    """まだ知らせていないイメージの通知。"""

    def __init__(self, rows: list[RepoImage], recipients: list[str] | None = None) -> None:
        super().__init__(recipients)
        self._rows = [row for row in rows if row.needs_notice]

    def has_content(self) -> bool:
        return bool(self._rows)

    def default_recipients(self) -> list[str]:
        return recipient_resolver.resolve_admin_recipient()

    def build_message(self) -> str:
        emoji, label = CRAWLER_LABELS[CrawlerType.IMAGEWATCH]
        outdated = [row for row in self._rows if row.is_outdated]
        unmonitored = [row for row in self._rows if not row.is_outdated]
        return truncate_for_slack("\n".join([
            f"{emoji} *{label}のお知らせ*", "",
            *self._section(":warning: *セキュリティ修正があります*", outdated, _outdated_line),
            *self._section(
                ":grey_question: *監視できないイメージ*（対応表に無い・版が固定されていない）",
                unmonitored, _unmonitored_line,
            ),
            f">詳細（「依存ライブラリ」タブの「Docker イメージ」）: {DEPS_IMAGES.url()}",
        ]))

    @staticmethod
    def _section(
        heading: str, rows: list[RepoImage], line: Callable[[RepoImage], str],
    ) -> list[str]:
        if not rows:
            return []
        shown = rows[:DEFAULT_MAX_NOTIFIED_ITEMS]
        return [heading, *map(line, shown), *overflow_lines(len(rows), len(shown)), ""]

    def send(self) -> bool:
        """送信し、成功したときだけ、知らせた内容として記録する（失敗したら翌日にやり直す）。"""
        sent = super().send()
        if sent:
            for row in self._rows:
                row.notified_key = row.notice_key
        return sent


_RUNNING_LABELS = {
    RunningState.MISMATCH: "版が違う",
    RunningState.NOT_RUNNING: "動いていない",
    RunningState.STALE: "報告が届いていない",
}


def _running_line(row: RepoImage) -> str:
    running = f" → 稼働中 {escape_mrkdwn(row.running_tag)}" if row.running_tag else ""
    label = _RUNNING_LABELS[RunningState(row.running_state or "")]
    declared = escape_mrkdwn(f"{row.image}:{row.tag}")
    return f"• `{row.repo_full_name}` {declared}{running}（{label}）"


class RunningImageNotifier(Notifier):
    """稼働中のイメージが宣言と違う・報告が届かない、の通知（内容が変わったときだけ）。"""

    def __init__(self, rows: list[RepoImage], recipients: list[str] | None = None) -> None:
        super().__init__(recipients)
        self._rows = [row for row in rows if row.needs_running_notice]

    def has_content(self) -> bool:
        return bool(self._rows)

    def default_recipients(self) -> list[str]:
        return recipient_resolver.resolve_admin_recipient()

    def build_message(self) -> str:
        shown = self._rows[:DEFAULT_MAX_NOTIFIED_ITEMS]
        return truncate_for_slack("\n".join([
            ":whale: *稼働中のイメージが、宣言と違います*", "",
            *map(_running_line, shown), *overflow_lines(len(self._rows), len(shown)), "",
            f">詳細（「依存ライブラリ」タブの「Docker イメージ」）: {DEPS_IMAGES.url()}",
        ]))

    def send(self) -> bool:
        sent = super().send()
        if sent:
            for row in self._rows:
                row.mark_running_notified()
        return sent
