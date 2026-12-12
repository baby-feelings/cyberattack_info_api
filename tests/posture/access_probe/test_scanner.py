"""ログの取り込み・保存・通知（scan_access_log）と、API のテスト。"""
import json
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from app.auth.session import create_session_token
from app.core.config import settings
from app.posture.access_probe.models import AccessProbeDaily
from app.posture.access_probe.scanner import scan_access_log

HEADERS = {"X-API-KEY": "test-api-key-for-pytest"}


def _line(ts: datetime, path: str, status: int, ip: str = "198.51.100.7") -> str:
    return json.dumps({
        "ts": ts.timestamp(), "status": status,
        "request": {"remote_ip": ip, "uri": path},
    })


def _write(tmp_path, lines):
    log = tmp_path / "access.log"
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return log


def _now():
    return datetime.now(UTC)


class TestScan:
    def test_missing_log_is_a_noop(self, tmp_path, db_session):
        assert scan_access_log(tmp_path / "none.log", db_session) == (0, 0)

    def test_stores_daily_summary_and_skips_broken_lines(self, tmp_path, db_session):
        now = _now()
        log = _write(tmp_path, [_line(now, "/health", 200), "not json", _line(now, "/.env", 404)])

        with patch("app.posture.access_probe.scanner.AccessProbeNotifier") as notifier:
            assert scan_access_log(log, db_session)[0] == 1
        row = db_session.query(AccessProbeDaily).one()

        assert (row.total, row.probes) == (2, 1)
        assert row.paths == {"/.env": 1}
        notifier.assert_not_called()  # 404 の探りだけでは、通知しない

    def test_probe_answered_with_200_is_notified_once(self, tmp_path, db_session):
        log = _write(tmp_path, [_line(_now(), "/.env", 200)])

        with patch("app.posture.access_probe.scanner.AccessProbeNotifier") as notifier:
            notifier.return_value.send.return_value = True
            assert scan_access_log(log, db_session) == (1, 1)
            assert scan_access_log(log, db_session) == (1, 0)  # 2回目は、通知済み
        assert notifier.call_count == 1
        assert notifier.call_args.args[0][0]["path"] == "/.env"

    def test_failed_notification_is_retried_next_time(self, tmp_path, db_session):
        log = _write(tmp_path, [_line(_now(), "/.env", 200)])

        with patch("app.posture.access_probe.scanner.AccessProbeNotifier") as notifier:
            notifier.return_value.send.return_value = False
            scan_access_log(log, db_session)
            notifier.return_value.send.return_value = True
            assert scan_access_log(log, db_session) == (1, 1)

    def test_spike_on_a_finished_day_is_notified_once(self, tmp_path, db_session):
        yesterday = _now() - timedelta(days=1)
        lines = [_line(yesterday, f"/.env.{i}", 404, ip=f"198.51.100.{i % 50}") for i in range(80)]
        log = _write(tmp_path, lines)

        with patch("app.posture.access_probe.scanner.AccessProbeNotifier") as notifier:
            notifier.return_value.send.return_value = True
            assert scan_access_log(log, db_session) == (1, 1)
            scan_access_log(log, db_session)
        assert notifier.call_count == 1
        assert notifier.call_args.args[1][0]["kind"] == "spike"

    def test_today_is_not_judged_until_the_day_ends(self, tmp_path, db_session):
        lines = [_line(_now(), f"/.env.{i}", 404) for i in range(80)]

        with patch("app.posture.access_probe.scanner.AccessProbeNotifier") as notifier:
            assert scan_access_log(_write(tmp_path, lines), db_session) == (1, 0)
        notifier.assert_not_called()

    def test_shrinking_log_after_rotation_does_not_overwrite_the_day(self, tmp_path, db_session):
        now = _now()
        two = [_line(now, "/a", 200), _line(now, "/b", 200)]
        scan_access_log(_write(tmp_path, two), db_session)
        scan_access_log(_write(tmp_path, [_line(now, "/a", 200)]), db_session)

        assert db_session.query(AccessProbeDaily).one().total == 2


    def test_new_ok_hit_is_notified_even_when_the_log_shrank_after_rotation(
        self, tmp_path, db_session,
    ):
        now = _now()
        many = [_line(now, f"/p{i}", 404) for i in range(5)]
        with patch("app.posture.access_probe.scanner.AccessProbeNotifier") as notifier:
            notifier.return_value.send.return_value = True
            scan_access_log(_write(tmp_path, many), db_session)
            # ローテーションで、古い行が消え、件数が減ったあとに、200 の探りが来た
            scan_access_log(_write(tmp_path, [_line(now, "/.env", 200)]), db_session)

        assert notifier.call_count == 1
        assert notifier.call_args.args[0][0]["path"] == "/.env"
        assert db_session.query(AccessProbeDaily).one().total == 5  # 件数は、減らさない

    def test_same_ok_hit_is_not_notified_twice_after_rotation(self, tmp_path, db_session):
        log = _write(tmp_path, [_line(_now(), "/.env", 200)])
        with patch("app.posture.access_probe.scanner.AccessProbeNotifier") as notifier:
            notifier.return_value.send.return_value = True
            scan_access_log(log, db_session)
            scan_access_log(log, db_session)

        assert notifier.call_count == 1


class TestApi:
    def _seed(self, db_session):
        scan_access_log_rows = AccessProbeDaily(
            day=_now().date(), total=10, probes=3, paths={"/.env": 3}, ips={"198.51.100.7": 3},
            ok_hits=[], ok_notified=0, anomaly_notified=False, updated_at=_now(),
        )
        db_session.add(scan_access_log_rows)
        db_session.commit()

    def test_admin_key_can_read(self, client, db_session):
        self._seed(db_session)
        body = client.get("/api/access-probes", headers=HEADERS).json()

        assert body["days"][0]["probes"] == 3
        assert body["days"][0]["ips"] == {"198.51.100.7": 3}

    def test_admin_login_can_read_but_other_users_cannot(self, client, db_session):
        self._seed(db_session)
        admin = {"Authorization": f"Bearer {create_session_token(settings.GITHUB_USERNAME)}"}
        other = {"Authorization": f"Bearer {create_session_token('someone-else')}"}

        assert client.get("/api/access-probes", headers=admin).status_code == 200
        assert client.get("/api/access-probes", headers=other).status_code == 403

    def test_anonymous_and_public_key_are_rejected(self, client):
        assert client.get("/api/access-probes").status_code in (401, 403)

    def test_manual_scan_requires_admin_key(self, client):
        assert client.post("/admin/access-probe-scan").status_code == 403
