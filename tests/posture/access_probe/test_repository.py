"""攻撃試行の日別集計の保存と、通知済みの管理のテスト。"""
from datetime import UTC, date, datetime

from app.posture.access_probe.aggregate import DaySummary
from app.posture.access_probe.models import AccessProbeDaily
from app.posture.access_probe.repository import AccessProbeRepository

DAY = date(2026, 12, 20)
NOW = datetime(2026, 12, 20, 1, tzinfo=UTC)


def _row(day: date, probes: int = 0, ok_hits: list | None = None) -> AccessProbeDaily:
    return AccessProbeDaily(
        day=day, total=probes, probes=probes, paths={}, ips={}, ok_hits=ok_hits or [],
        ok_notified=0, anomaly_notified=False, updated_at=NOW,
    )


class TestAccessProbeRepository:
    def test_store_keeps_larger_counts_after_log_rotation(self, db_session):
        """ログのローテーションで件数が減っても、保存済みの件数を小さくしないこと。"""
        repository = AccessProbeRepository(db_session)
        repository.store(DAY, DaySummary(total=10, probes=5, paths={"/.env": 5}))
        db_session.flush()
        row = repository.store(DAY, DaySummary(total=3, probes=1))
        assert (row.total, row.probes, row.paths) == (10, 5, {"/.env": 5})

    def test_previous_probes_covers_only_the_window_before_the_day(self, db_session):
        db_session.add_all([
            _row(date(2026, 12, 12), 1), _row(date(2026, 12, 13), 2),
            _row(date(2026, 12, 19), 3), _row(DAY, 4),
        ])
        db_session.flush()
        found = AccessProbeRepository(db_session).previous_probes(DAY, 7)
        assert sorted(found) == [2, 3]

    def test_mark_notified_leaves_the_unfinished_day_open_for_anomalies(self, db_session):
        """当日は、200 応答だけを通知済みにし、急増・集中の判定は、翌日に残すこと。"""
        hit = {"ts": "t", "ip": "198.51.100.7", "path": "/.env", "notified": False}
        yesterday, today = _row(date(2026, 12, 19), ok_hits=[hit]), _row(DAY, ok_hits=[hit])
        repository = AccessProbeRepository(db_session)
        repository.mark_notified([yesterday, today], today=DAY)
        assert (yesterday.anomaly_notified, today.anomaly_notified) == (True, False)
        assert repository.unnotified_ok_hits(today) == []
        assert today.ok_notified == 1
