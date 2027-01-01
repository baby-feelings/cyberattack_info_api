"""探り検知の精度（圧縮ログ・要確認の応答・パスのデコード・追加パターン）のテスト。"""
import gzip
import json
import time
from datetime import UTC, datetime
from unittest.mock import patch

import pytest

from app.main import app
from app.posture.access_probe.aggregate import summarize
from app.posture.access_probe.classify import LogHit, ProbeKind, parse_line, probe_kind
from app.posture.access_probe.log_reader import read_hits
from app.posture.access_probe.models import AccessProbeDaily
from app.posture.access_probe.notifier import AccessProbeNotifier
from app.posture.access_probe.scanner import scan_access_log

HEADERS = {"X-API-KEY": "test-api-key-for-pytest"}
TS = datetime(2026, 12, 7, 3, tzinfo=UTC)
NOTIFIER = "app.posture.access_probe.scanner.AccessProbeNotifier"


def _line(path="/.env", status=404, *, host="api.example.com", tls=True):
    request = {"remote_ip": "198.51.100.7", "method": "GET", "host": host, "uri": path}
    if tls:
        request["tls"] = {"version": 772}
    return json.dumps({"ts": TS.timestamp(), "status": status, "request": request})


def _write(file, *lines):
    text = "".join(f"{line}\n" for line in lines)
    if file.suffix == ".gz":
        with gzip.open(file, "wt", encoding="utf-8") as handle:
            handle.write(text)
    else:
        file.write_text(text, encoding="utf-8")
    return file


def _day(*lines):
    return summarize([parse_line(line) for line in lines])[TS.date()]


class TestCompressedLogs:
    def test_daily_summary_reads_compressed_rotations(self, tmp_path):
        log = _write(tmp_path / "access.log", _line("/a", 200))
        _write(tmp_path / "access-2026-12-06T00-00-00.000.log.gz", _line("/b", 200))

        assert sorted(h.path for h in read_hits(log)) == ["/a", "/b"]

    def test_a_file_being_compressed_is_not_counted_twice(self, tmp_path):
        log = _write(tmp_path / "access.log", _line("/a", 200))
        _write(tmp_path / "access-1.log", _line("/b", 200))
        _write(tmp_path / "access-1.log.gz", _line("/b", 200))

        assert sorted(h.path for h in read_hits(log)) == ["/a", "/b"]

    def test_scanning_twice_keeps_counts_and_notifies_once(self, tmp_path, db_session):
        log = _write(tmp_path / "access.log", _line("/x", 200))
        _write(tmp_path / "access-1.log.gz", _line("/.env", 200), _line("/.env.bak", 206))
        with patch(NOTIFIER) as notifier:
            notifier.return_value.send.return_value = True
            assert scan_access_log(log, db_session) == (1, 2)
            assert scan_access_log(log, db_session) == (1, 0)

        assert notifier.call_count == 1
        assert db_session.query(AccessProbeDaily).one().total == 3


class TestReviewStatuses:
    @pytest.mark.parametrize("status", [201, 206, 301, 302, 304, 307, 308])
    def test_other_success_and_redirects_need_review(self, status):
        day = _day(_line(status=status))

        assert [h.status for h in day.review_hits] == [status]
        assert day.ok_hits == []

    @pytest.mark.parametrize("line", [
        _line(status=200), _line(status=204), _line(status=404), _line(status=500),
        _line(status=308, tls=False),
        _line(status=302, host="grafana.api.example.com"),
        _line("/health", status=206),
    ])
    def test_these_do_not_need_review(self, line):
        assert _day(line).review_hits == []

    def test_review_hit_is_stored_notified_once_and_retried(self, tmp_path, db_session):
        log = _write(tmp_path / "access.log", _line(status=206))
        with patch(NOTIFIER) as notifier:
            notifier.return_value.send.return_value = False
            scan_access_log(log, db_session)
            notifier.return_value.send.return_value = True
            assert scan_access_log(log, db_session) == (1, 1)
            assert scan_access_log(log, db_session) == (1, 0)
        row = db_session.query(AccessProbeDaily).one()

        assert [(h["status"], h["notified"]) for h in row.review_hits] == [(206, True)]
        assert row.ok_hits == []

    def test_message_separates_review_hits_from_ok_hits(self):
        hit = {"ts": "t", "ip": "198.51.100.7", "path": "/.env", "status": 206}
        message = AccessProbeNotifier([], [], recipients=["a"], review_hits=[hit]).build_message()

        assert "要確認" in message and "206" in message
        assert "200（成功）" not in message

    def test_api_returns_the_review_count(self, client, tmp_path, db_session):
        with patch(NOTIFIER) as notifier:
            notifier.return_value.send.return_value = True
            scan_access_log(_write(tmp_path / "access.log", _line(status=206)), db_session)
        with patch("app.posture.access_probe.router.date") as today:
            today.today.return_value = TS.date()
            body = client.get("/api/access-probes", headers=HEADERS).json()

        assert (body["days"][0]["review_hits"], body["days"][0]["ok_hits"]) == (1, 0)


class TestDecodedPaths:
    @pytest.mark.parametrize("path", ["/%2eenv", "/%252eenv", "/.%65nv", "/wp%2Dlogin.php"])
    def test_encoded_paths_are_matched_up_to_twice(self, path):
        assert probe_kind(path) is not None

    def test_triple_encoding_is_left_alone(self):
        assert probe_kind("/%25252eenv") is None

    def test_long_paths_are_matched_before_they_are_cut(self):
        hit = parse_line(_line("/" + "a" * 300 + ".php", 206))
        day = summarize([hit])[TS.date()]

        assert day.probes == 1
        assert [len(p) for p in day.paths] == [200]

    def test_the_path_is_stored_as_received(self, tmp_path, db_session):
        with patch(NOTIFIER) as notifier:
            notifier.return_value.send.return_value = True
            scan_access_log(_write(tmp_path / "access.log", _line("/%2eenv", 200)), db_session)
        row = db_session.query(AccessProbeDaily).one()

        assert list(row.paths) == ["/%2eenv"]
        assert row.ok_hits[0]["path"] == "/%2eenv"


class TestAddedPatterns:
    @pytest.mark.parametrize(("path", "kind"), [
        ("/phpinfo", ProbeKind.SCRIPT),
        ("/wp-json/wp/v2/users", ProbeKind.WORDPRESS),
        ("/credentials", ProbeKind.SECRETS),
        ("/a/credentials.json", ProbeKind.SECRETS),
        ("/serviceAccountKey.json", ProbeKind.SECRETS),
        ("/x-firebase-adminsdk-1.json", ProbeKind.SECRETS),
        ("/.vscode/sftp.json", ProbeKind.SECRETS),
        ("/.docker/config.json", ProbeKind.SECRETS),
        ("/.kube/config", ProbeKind.SECRETS),
        ("/docker-compose.yml", ProbeKind.SECRETS),
        ("/config.json", ProbeKind.SECRETS),
    ])
    def test_added_paths_are_probes(self, path, kind):
        assert probe_kind(path) is kind

    def test_none_of_the_apps_routes_are_probes(self):
        routes = set(app.openapi()["paths"]) | {
            "/", "/admin/kev-crawl", "/docs", "/redoc", "/openapi.json", "/metrics", "/mcp",
            "/taxii2/", "/.well-known/oauth-authorization-server", "/public/plugins/x/config.json",
        }

        assert [p for p in routes if probe_kind(p) is not None] == []


class TestDefaults:
    def test_unknown_connection_type_is_treated_as_encrypted(self):
        assert LogHit(ts=TS, ip="1", path="/.env", status=308).tls is True


# ── 非常に長いパス ────────────────────────────────
@pytest.mark.parametrize("path", [
    "/" + "serviceaccount" * 60_000,
    "/" + "firebase-adminsdk" * 60_000,
    "/" + "%25" * 300_000,
])
def test_very_long_path_is_classified_quickly(path: str) -> None:
    started = time.perf_counter()
    probe_kind(path)
    assert time.perf_counter() - started < 0.5


@pytest.mark.parametrize("path", ["/.env/" + "a" * 20_000, "/" + "a" * 20_000 + ".php"])
def test_head_and_tail_of_very_long_path_are_still_matched(path: str) -> None:
    assert probe_kind(path) is not None
