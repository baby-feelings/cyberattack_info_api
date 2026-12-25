"""期限の判定に使う検知の集まり（`SlaItems`）の集計。"""
from datetime import UTC, datetime, timedelta

from app.posture.sla.items import SlaItem, SlaItems

NOW = datetime(2026, 1, 31, tzinfo=UTC)


def _item(repo, *, age_days, deadline=7, resolved_after=None, package="pkg", triage=None):
    detected = NOW - timedelta(days=age_days)
    return SlaItem(
        repo_full_name=repo, package_name=package, installed_version="1.0",
        osv_id="GHSA-x", severity="HIGH", is_kev=False, detected_at=detected,
        resolved_at=None if resolved_after is None else detected + timedelta(days=resolved_after),
        deadline_days=deadline, triage_hours=triage,
    )


def test_summary_counts_open_overdue_and_resolved():
    items = SlaItems([
        _item("o/a", age_days=10), _item("o/a", age_days=1),
        _item("o/b", age_days=20, resolved_after=4), _item("o/b", age_days=3, deadline=None),
    ])

    summary = items.summary(NOW)

    assert (summary.open_with_deadline, summary.overdue, summary.resolved) == (2, 1, 1)
    assert summary.mttr_days == 4.0


def test_repo_stats_put_overdue_repositories_first():
    items = SlaItems([_item("o/a", age_days=1), _item("o/b", age_days=10)])

    assert [s.repo_full_name for s in items.by_repo(NOW)] == ["o/b", "o/a"]


def test_overdue_lists_longest_overdue_first():
    items = SlaItems([
        _item("o/a", age_days=8, package="new"), _item("o/a", age_days=30, package="old"),
    ])

    assert [i.package_name for i in items.overdue(NOW)] == ["old", "new"]
    assert items.triage_overdue(NOW) == []


def test_empty_collection_has_no_average():
    assert SlaItems([]).summary(NOW).mttr_days is None
