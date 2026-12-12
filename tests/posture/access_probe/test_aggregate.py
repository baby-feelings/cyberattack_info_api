"""日別の集計と、異常（急増・IP の集中）の検出のテスト。"""
from datetime import UTC, date, datetime

from app.posture.access_probe.aggregate import detect_anomalies, summarize
from app.posture.access_probe.classify import LogHit


def _hit(path="/health", status=200, ip="203.0.113.1", day=7, hour=3):
    ts = datetime(2026, 12, day, hour, tzinfo=UTC)
    return LogHit(ts=ts, ip=ip, path=path, status=status)


class TestSummarize:
    def test_counts_are_grouped_by_utc_day(self):
        result = summarize([_hit(day=7), _hit(day=7, path="/.env", status=404), _hit(day=8)])

        assert result[date(2026, 12, 7)].total == 2
        assert result[date(2026, 12, 7)].probes == 1
        assert result[date(2026, 12, 8)].total == 1
        assert result[date(2026, 12, 8)].probes == 0

    def test_only_probes_feed_the_path_and_ip_breakdown(self):
        result = summarize([
            # 正常なアクセスの IP は残さない
            _hit(path="/api/sla", ip="10.0.0.1"),
            _hit(path="/.env", status=404, ip="198.51.100.7"),
            _hit(path="/.env", status=404, ip="198.51.100.8"),
            _hit(path="/wp-login.php", status=404, ip="198.51.100.7"),
        ])
        day = result[date(2026, 12, 7)]

        assert day.paths == {"/.env": 2, "/wp-login.php": 1}
        assert day.ips == {"198.51.100.7": 2, "198.51.100.8": 1}

    def test_probe_answered_with_200_is_listed_as_ok_hit(self):
        result = summarize([_hit(path="/.env", status=200), _hit(path="/.git/config", status=403)])
        day = result[date(2026, 12, 7)]

        assert day.probes == 2
        assert [(h.path, h.status) for h in day.ok_hits] == [("/.env", 200)]

    def test_breakdown_is_limited_to_the_top_entries(self):
        hits = [_hit(path=f"/.env.{i}", status=404, ip=f"198.51.100.{i}") for i in range(40)]
        day = summarize(hits)[date(2026, 12, 7)]

        assert len(day.paths) == 20 and len(day.ips) == 20
        assert day.probes == 40  # 件数そのものは、切り捨てない

    def test_empty_input_gives_an_empty_result(self):
        assert summarize([]) == {}


class TestDetectAnomalies:
    def test_spike_when_probes_exceed_the_multiple_of_the_recent_median(self):
        alerts = detect_anomalies(
            today_probes=120, today_top_ip=("198.51.100.7", 10),
            previous_probes=[10, 12, 8, 11, 9, 10, 13],
            spike_factor=5, spike_min=50, ip_threshold=100,
        )

        assert [a.kind for a in alerts] == ["spike"]

    def test_no_spike_below_the_minimum_even_if_it_is_many_times_the_median(self):
        alerts = detect_anomalies(
            today_probes=30, today_top_ip=None, previous_probes=[1, 0, 2, 1, 0, 1, 0],
            spike_factor=5, spike_min=50, ip_threshold=100,
        )

        assert alerts == []

    def test_concentration_on_one_ip(self):
        alerts = detect_anomalies(
            today_probes=150, today_top_ip=("198.51.100.7", 140), previous_probes=[100] * 7,
            spike_factor=5, spike_min=50, ip_threshold=100,
        )

        assert [(a.kind, a.detail) for a in alerts] == [("ip_concentration", "198.51.100.7")]

    def test_a_quiet_day_raises_nothing(self):
        assert detect_anomalies(
            today_probes=5, today_top_ip=("198.51.100.7", 5), previous_probes=[4, 6, 5],
            spike_factor=5, spike_min=50, ip_threshold=100,
        ) == []
