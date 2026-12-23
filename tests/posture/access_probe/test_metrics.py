"""攻撃試行の運用監視メトリクス（直近24時間。Grafana 用）のテスト。"""
import gzip
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from app.core.config import settings
from app.posture.access_probe import metrics
from app.posture.access_probe.classify import ProbeKind
from app.posture.access_probe.log_reader import AccessLogMissingError
from app.posture.access_probe.metrics import (
    AttackMetricsCollector,
    build_attack_families,
    register_attack_metrics,
)

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
API_HOST = "api.example.com"
GRAFANA_HOST = "grafana.api.example.com"
DASHBOARD = Path("deploy/grafana/dashboards/cyberattack-info-api-overview.json")


def _line(path="/.env", status=404, *, host=API_HOST, method="GET", ago=timedelta(hours=1)):
    return json.dumps({
        "ts": (NOW - ago).timestamp(), "status": status,
        "request": {"remote_ip": "198.51.100.7", "method": method, "host": host, "uri": path},
    })


def _write(tmp_path, *lines):
    log = tmp_path / "access.log"
    log.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    return log


def _samples(families):
    return {
        (s.name, *s.labels.values()): s.value for family in families for s in family.samples
    }


class TestProbes:
    def test_counts_by_site_and_kind(self, tmp_path):
        log = _write(
            tmp_path, _line("/.env"), _line("/.git/config"), _line("/wp-login.php"),
            _line("/.env", host=GRAFANA_HOST), _line("/health", 200),
        )
        got = _samples(build_attack_families(log, NOW))

        assert got["attack_probes_24h", "api", "secrets"] == 2
        assert got["attack_probes_24h", "api", "wordpress"] == 1
        assert got["attack_probes_24h", "grafana", "secrets"] == 1

    def test_every_combination_is_exposed_even_at_zero(self, tmp_path):
        got = _samples(build_attack_families(_write(tmp_path, _line("/health", 200)), NOW))

        for site in ("api", "grafana"):
            assert got["attack_probes_exposed_24h", site] == 0
            for kind in ProbeKind:
                assert got["attack_probes_24h", site, kind.value] == 0

    def test_accesses_older_than_24_hours_are_not_counted(self, tmp_path):
        log = _write(tmp_path, _line(ago=timedelta(hours=25)), _line(ago=timedelta(hours=23)))
        assert _samples(build_attack_families(log, NOW))["attack_probes_24h", "api", "secrets"] == 1

    def test_only_probes_answered_with_200_are_exposed(self, tmp_path):
        log = _write(tmp_path, _line("/.env", 200), _line("/.env", 404), _line("/health", 200))
        got = _samples(build_attack_families(log, NOW))
        assert got["attack_probes_exposed_24h", "api"] == 1

    def test_ip_and_path_never_become_labels(self, tmp_path):
        families = build_attack_families(_write(tmp_path, _line("/.env.secret-name")), NOW)
        labels = {name for f in families for s in f.samples for name in s.labels}
        assert labels == {"site", "kind"}


class TestGrafanaLoginFailures:
    def test_counts_rejected_logins_on_grafana_only(self, tmp_path):
        log = _write(
            tmp_path,
            _line("/login", 401, host=GRAFANA_HOST, method="POST"),
            _line("/login", 429, host=GRAFANA_HOST, method="POST"),
            _line("/login", 200, host=GRAFANA_HOST, method="POST"),  # 成功
            _line("/login", 401, host=GRAFANA_HOST),  # 画面の表示
            _line("/login", 401, method="POST"),  # API 側に、この入口は無い
        )
        got = _samples(build_attack_families(log, NOW))
        assert got["attack_login_failures_24h", "grafana"] == 2


class TestLogFiles:
    def test_compressed_rotated_log_is_included(self, tmp_path):
        """ログの切り替え直後に、件数が急に減って見えないようにする。"""
        log = _write(tmp_path, _line())
        rotated = tmp_path / "access-2026-12-23T11-00-00.000.log.gz"
        with gzip.open(rotated, "wt", encoding="utf-8") as handle:
            handle.write(_line(ago=timedelta(hours=2)) + "\n")
        os.utime(rotated, (NOW.timestamp(), NOW.timestamp()))

        assert _samples(build_attack_families(log, NOW))["attack_probes_24h", "api", "secrets"] == 2

    def test_missing_log_is_an_error_not_zero(self, tmp_path):
        with pytest.raises(AccessLogMissingError):
            build_attack_families(tmp_path / "none.log", NOW)


class TestCollector:
    def test_reads_the_log_once_within_the_refresh_interval(self):
        collector = AttackMetricsCollector()
        with patch.object(metrics, "build_attack_families", return_value=[]) as build:
            collector.collect()
            collector.collect()
        assert build.call_count == 1

    def test_failure_drops_the_previous_result(self):
        """古い件数や 0 件を出し続けず、「データなし」にする。"""
        collector = AttackMetricsCollector(ttl_seconds=0)
        with patch.object(metrics, "build_attack_families", return_value=["ok"]):
            assert collector.collect() == ["ok"]
        with patch.object(metrics, "build_attack_families", side_effect=OSError):
            assert collector.collect() == []

    def test_never_touches_the_database(self, tmp_path):
        """Neon を起こさない（Issue #741）。"""
        log = _write(tmp_path, _line())
        with (
            patch.object(settings, "ACCESS_LOG_PATH", str(log)),
            patch("sqlalchemy.engine.Engine.connect", side_effect=AssertionError("DB")),
        ):
            assert AttackMetricsCollector().collect()

    def test_registration_is_idempotent(self):
        assert register_attack_metrics() is register_attack_metrics()

    def test_exposed_through_the_metrics_endpoint(self, client, tmp_path):
        log = _write(tmp_path, _line(ago=NOW - datetime.now(UTC)))
        collector = register_attack_metrics()
        collector.invalidate()
        with (
            patch.object(settings, "ACCESS_LOG_PATH", str(log)),
            patch("app.core.metrics.settings.METRICS_API_KEY", "k"),
        ):
            res = client.get("/metrics", headers={"Authorization": "Bearer k"})
        collector.invalidate()
        assert 'attack_probes_24h{kind="secrets",site="api"} 1.0' in res.text


class TestDashboard:
    def test_every_probe_kind_has_a_panel_query(self):
        """種類を足したとき、Grafana の凡例の名前の付け忘れに気づけるようにする。"""
        text = DASHBOARD.read_text(encoding="utf-8")
        for kind in ProbeKind:
            assert f'kind=\\"{kind.value}\\"' in text, kind

    def test_missing_data_is_not_shown_in_green(self):
        """値が無いとき、stat は基準の色になる。緑だと、安全だと誤解させる。"""
        panels = json.loads(DASHBOARD.read_text(encoding="utf-8"))["panels"]
        stats = [
            p for p in panels
            if p["type"] == "stat" and "attack_" in p["targets"][0]["expr"]
        ]
        assert len(stats) == 3
        for panel in stats:
            steps = panel["fieldConfig"]["defaults"]["thresholds"]["steps"]
            assert steps[0] == {"color": "orange"}, panel["title"]
            assert steps[1] == {"color": "green", "value": 0}, panel["title"]
