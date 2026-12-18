"""KEV 照合の候補（`unmatched_kev`）の Slack 通知（Issue #695）。

候補は検知ではなく「要確認」なので、登録ユーザー全員ではなく、管理者の Webhook にだけ送る。
"""
from app.core.notifications import recipients as recipient_resolver
from app.core.notifications.base import Notifier, overflow_lines
from app.core.notifications.slack import escape_mrkdwn, truncate_for_slack
from app.depscan.scan.unmatched_kev import UnmatchedKevCandidate

# Slack に出す最大件数（残りは件数だけ示す）
_MAX_ITEMS = 10


class UnmatchedKevNotifier(Notifier):
    def __init__(
        self, candidates: list[UnmatchedKevCandidate], recipients: list[str] | None = None,
    ) -> None:
        super().__init__(recipients)
        self._candidates = candidates

    def has_content(self) -> bool:
        return bool(self._candidates)

    def default_recipients(self) -> list[str]:
        return recipient_resolver.resolve_admin_recipient()

    def build_message(self) -> str:
        lines = [
            ":mag: *KEV 掲載の脆弱性に、要確認の依存があります*",
            ">OSV が依存パッケージに紐付けていない勧告のため、通常の検知に出ません。"
            "影響があるか、勧告と使用中の版を確認してください。",
        ]
        for c in self._candidates[:_MAX_ITEMS]:
            note = "" if c.version_listed else "（勧告に版の一覧がなく、版は不明）"
            lines.append(
                f"• *{escape_mrkdwn(c.cve_id)}* {escape_mrkdwn(c.package_name)} "
                f"{escape_mrkdwn(c.installed_version)} ({escape_mrkdwn(c.ecosystem)}) — "
                f"{escape_mrkdwn(', '.join(c.repos))}{note}",
            )
        lines += overflow_lines(len(self._candidates), _MAX_ITEMS)
        return truncate_for_slack("\n".join(lines))


def notify_unmatched_kev(candidates: list[UnmatchedKevCandidate]) -> None:
    """候補があるときだけ、管理者に通知する。"""
    if candidates:
        UnmatchedKevNotifier(candidates).send()
