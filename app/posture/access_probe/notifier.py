"""攻撃試行の通知（Issue #588）。送り先は、管理者（`GITHUB_USERNAME`）だけ。

外から来た文字列（パス・IP）は、Slack の mrkdwn として無害化して埋め込む。
"""
from typing import Any

from app.core.notifications import recipients as recipient_resolver
from app.core.notifications.base import Notifier, overflow_lines
from app.core.notifications.slack import DASHBOARD_URL, escape_mrkdwn, truncate_for_slack

_MAX_ITEMS = 10

_ANOMALY_LABELS = {"spike": "探りの急増", "ip_concentration": "1つの IP への集中"}


def _hit_section(hits: list[dict[str, Any]], headline: str, note: str) -> list[str]:
    """探りへの応答の一覧（見出し・説明・先頭の数件・残りの件数）。

    応答の状態（`status`）があるもの（要確認）は、行に添える。
    """
    lines = [headline, note]
    for hit in hits[:_MAX_ITEMS]:
        status = f"応答: {hit['status']} " if "status" in hit else ""
        lines.append(
            f"• `{escape_mrkdwn(hit['path'])}` {status}接続元: `{escape_mrkdwn(hit['ip'])}`"
            f"（{escape_mrkdwn(hit['ts'])}）",
        )
    return [*lines, *overflow_lines(len(hits), _MAX_ITEMS), ""]


class AccessProbeNotifier(Notifier):
    """探りに 200 や要確認の応答を返した・探りが急増した・1つの IP に集中した、を知らせる。

    Args:
        ok_hits: 探りに 200 を返したもの。各要素は {"ts", "ip", "path"}
        anomalies: 日次の異常。各要素は {"day", "kind"（spike・ip_concentration）, "detail"}
    """

    def __init__(
        self, ok_hits: list[dict[str, Any]], anomalies: list[dict[str, Any]],
        recipients: list[str] | None = None,
        review_hits: list[dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(recipients)
        self._ok_hits = ok_hits
        self._anomalies = anomalies
        self._review_hits = review_hits or []

    def has_content(self) -> bool:
        return bool(self._ok_hits or self._review_hits or self._anomalies)

    def default_recipients(self) -> list[str]:
        return recipient_resolver.resolve_admin_recipient()

    def build_message(self) -> str:
        lines: list[str] = []
        if self._ok_hits:
            lines += _hit_section(
                self._ok_hits,
                ":rotating_light: *探りのアクセスに、200（成功）を返しました"
                f"（{len(self._ok_hits)}件）*",
                "中身が見えている可能性があります。そのパスのファイル・設定を確認してください。",
            )
        if self._review_hits:
            lines += _hit_section(
                self._review_hits,
                f":eyes: *探りへの要確認の応答があります（{len(self._review_hits)}件）*",
                "200 以外の成功・転送です。そのパスで何を返しているかを確認してください。",
            )
        if self._anomalies:
            lines.append(
                f":mag: *攻撃試行に、いつもと違う動きがあります（{len(self._anomalies)}件）*",
            )
            for item in self._anomalies:
                label = _ANOMALY_LABELS.get(item["kind"], item["kind"])
                lines.append(
                    f"• {escape_mrkdwn(str(item['day']))} {label}: {escape_mrkdwn(item['detail'])}",
                )
            lines.append("")
        lines.append(f">詳細（管理者のみ）: {DASHBOARD_URL}")
        return truncate_for_slack("\n".join(lines))
