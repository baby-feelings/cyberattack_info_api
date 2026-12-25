"""期限の判定に使う検知（`SlaItem`）と、その集まりの集計（`SlaItems`）。"""
from dataclasses import dataclass
from datetime import datetime, timedelta
from statistics import fmean

from app.core.findings.finding_format import severity_rank
from app.core.osv_client import is_malicious_advisory
from app.posture.sla.metrics import median_days
from app.posture.sla.policy import SlaPolicy
from app.posture.sla.schemas import (
    SlaOverdueItem,
    SlaRepoStat,
    SlaSeverityStat,
    SlaSummary,
    SlaTriageItem,
)

# 重要度の並び順（深刻な順）は SEVERITY_ORDER。ここに無い値（不明）は最後にまとめる
UNKNOWN_SEVERITY = "N/A"


@dataclass(frozen=True)
class SlaItem:
    """期限の判定に必要な項目だけを持つ、1件の検知。"""

    repo_full_name: str
    package_name: str
    installed_version: str
    osv_id: str
    severity: str
    is_kev: bool
    detected_at: datetime
    resolved_at: datetime | None
    deadline_days: int | None
    reopened_at: datetime | None = None
    # 影響判断の期限（時間。CRITICAL・KEV のみ）。未解決の例外なし検知だけが判断待ちになる
    triage_hours: int | None = None

    @property
    def due_at(self) -> datetime | None:
        """期限日時。期限が無い検知は None。"""
        if self.deadline_days is None:
            return None
        return self.detected_at + timedelta(days=self.deadline_days)

    def overdue_days(self, now: datetime) -> int:
        """期限を超えた日数（未解決のみ。期限内・期限なし・解決済みは 0）。"""
        due = self.due_at
        if self.resolved_at is not None or due is None or now <= due:
            return 0
        return max((now - due).days, 0)

    def is_overdue(self, now: datetime) -> bool:
        due = self.due_at
        return self.resolved_at is None and due is not None and now > due

    @property
    def triage_due_at(self) -> datetime | None:
        """影響判断の期限日時。対象外（CRITICAL でも KEV でもない）は None。"""
        if self.triage_hours is None:
            return None
        return self.detected_at + timedelta(hours=self.triage_hours)

    def triage_overdue_hours(self, now: datetime) -> int:
        """影響判断の期限を超えた時間（未解決のみ。期限内・対象外・解決済みは 0）。

        例外を登録した検知は `_to_items` が外すため、ここに残る未解決は「判断の記録が無い」もの。
        """
        due = self.triage_due_at
        if self.resolved_at is not None or due is None or now <= due:
            return 0
        return max(int((now - due).total_seconds() // 3600), 0)

    def is_triage_overdue(self, now: datetime) -> bool:
        due = self.triage_due_at
        return self.resolved_at is None and due is not None and now > due

    def days_to_resolve(self) -> float | None:
        """検知から解決までの日数（未解決は None）。"""
        if self.resolved_at is None:
            return None
        return (self.resolved_at - self.detected_at).total_seconds() / 86400


def _mttr(items: list[SlaItem]) -> float | None:
    """解決済みの検知の、平均対応日数（小数第1位）。解決が0件なら None。"""
    days = [d for item in items if (d := item.days_to_resolve()) is not None]
    return round(fmean(days), 1) if days else None


class SlaItems:
    """期限の判定に使う検知の集まり。件数・平均対応日数・期限超過の一覧を出す。"""

    def __init__(self, items: list[SlaItem]) -> None:
        self.items = items

    def summary(self, now: datetime) -> SlaSummary:
        """全体の件数と、平均・中央値の対応日数。"""
        return SlaSummary(
            open_with_deadline=sum(
                1 for i in self.items if i.resolved_at is None and i.deadline_days is not None
            ),
            overdue=sum(1 for i in self.items if i.is_overdue(now)),
            triage_overdue=sum(1 for i in self.items if i.is_triage_overdue(now)),
            resolved=sum(1 for i in self.items if i.resolved_at is not None),
            mttr_days=_mttr(self.items),
            median_days=median_days(self.items),
        )

    def by_severity(self, policy: SlaPolicy, now: datetime) -> list[SlaSeverityStat]:
        """重要度別（深刻な順）の件数と MTTR。"""
        severities = sorted(
            {item.severity for item in self.items},
            key=severity_rank,
        )
        stats = []
        for severity in severities:
            group = [i for i in self.items if i.severity == severity]
            stats.append(SlaSeverityStat(
                severity=severity,
                deadline_days=policy.days_for_severity(severity),
                open=sum(1 for i in group if i.resolved_at is None),
                overdue=sum(1 for i in group if i.is_overdue(now)),
                resolved=sum(1 for i in group if i.resolved_at is not None),
                mttr_days=_mttr(group),
            ))
        return stats


    def by_repo(self, now: datetime) -> list[SlaRepoStat]:
        """リポジトリ別の件数と MTTR（期限超過が多い順、同数なら未解決が多い順）。"""
        by_repo: dict[str, list[SlaItem]] = {}
        for item in self.items:
            by_repo.setdefault(item.repo_full_name, []).append(item)
        stats = [
            SlaRepoStat(
                repo_full_name=repo,
                open=sum(1 for i in group if i.resolved_at is None),
                overdue=sum(1 for i in group if i.is_overdue(now)),
                resolved=sum(1 for i in group if i.resolved_at is not None),
                mttr_days=_mttr(group),
            )
            for repo, group in by_repo.items()
        ]
        return sorted(stats, key=lambda s: (-s.overdue, -s.open, s.repo_full_name))


    def overdue(self, now: datetime) -> list[SlaOverdueItem]:
        """期限を超えている検知（超過日数が多い順）。"""
        overdue = [i for i in self.items if i.is_overdue(now)]
        overdue.sort(key=lambda i: (-i.overdue_days(now), i.repo_full_name, i.package_name))
        return [
            SlaOverdueItem(
                repo_full_name=i.repo_full_name,
                package_name=i.package_name,
                installed_version=i.installed_version,
                osv_id=i.osv_id,
                severity=None if i.severity == UNKNOWN_SEVERITY else i.severity,
                is_kev=i.is_kev,
                is_malicious=is_malicious_advisory(i.osv_id),
                detected_at=i.detected_at.isoformat(),
                # overdue の検知は期限を必ず持つ（is_overdue が deadline の有無を見ている）
                deadline_days=i.deadline_days or 0,
                due_at=(i.due_at or i.detected_at).isoformat(),
                overdue_days=i.overdue_days(now),
            )
            for i in overdue
        ]


    def triage_overdue(self, now: datetime) -> list[SlaTriageItem]:
        """影響判断の期限を超えている検知（超過時間が長い順）。"""
        late = [i for i in self.items if i.is_triage_overdue(now)]
        late.sort(key=lambda i: (-i.triage_overdue_hours(now), i.repo_full_name, i.package_name))
        return [
            SlaTriageItem(
                repo_full_name=i.repo_full_name,
                package_name=i.package_name,
                installed_version=i.installed_version,
                osv_id=i.osv_id,
                severity=None if i.severity == UNKNOWN_SEVERITY else i.severity,
                is_kev=i.is_kev,
                detected_at=i.detected_at.isoformat(),
                # late の検知は期限を必ず持つ（is_triage_overdue が期限の有無を見ている）
                triage_hours=i.triage_hours or 0,
                due_at=(i.triage_due_at or i.detected_at).isoformat(),
                overdue_hours=i.triage_overdue_hours(now),
            )
            for i in late
        ]
