"""探りアクセスの判定とログ行の解析のテスト。"""
import json

from app.posture.access_probe.classify import ProbeKind, is_probe_path, parse_line, probe_kind


def _line(**over):
    rec = {
        "level": "info", "ts": 1796680403.04, "msg": "handled request", "status": 200,
        "request": {"remote_ip": "203.0.113.9", "method": "GET", "uri": "/health"},
    }
    rec.update(over)
    return json.dumps(rec)


class TestIsProbePath:
    def test_common_scanner_paths_are_probes(self):
        for path in ("/.env", "/.git/config", "/wp-login.php", "/wp-admin/setup.php",
                     "/phpmyadmin/index.php", "/actuator/env", "/xmlrpc.php", "/vendor/phpunit/x",
                     "/.aws/credentials", "/server-status", "/.DS_Store", "/admin.php"):
            assert is_probe_path(path), path

    def test_matching_ignores_case_and_trailing_junk(self):
        assert is_probe_path("/WP-Login.php")
        assert is_probe_path("/sub/.env")

    def test_the_apps_own_routes_are_not_probes(self):
        for path in ("/health", "/api/vulnerabilities", "/auth/github/login", "/mcp",
                     "/.well-known/oauth-authorization-server", "/metrics", "/", "/api/sla"):
            assert not is_probe_path(path), path


class TestProbeKind:
    def test_each_kind_is_recognised(self):
        for path, kind in (
            ("/.env", ProbeKind.SECRETS), ("/.aws/credentials", ProbeKind.SECRETS),
            ("/wp-login.php", ProbeKind.WORDPRESS), ("/xmlrpc.php", ProbeKind.WORDPRESS),
            ("/phpmyadmin/index.php", ProbeKind.ADMIN), ("/actuator/env", ProbeKind.ADMIN),
            ("/shell.php", ProbeKind.SCRIPT), ("/cgi-bin/x", ProbeKind.SCRIPT),
            ("/backup.zip", ProbeKind.BACKUP),
        ):
            assert probe_kind(path) is kind, path

    def test_ordinary_path_has_no_kind(self):
        assert probe_kind("/health") is None


class TestParseLine:
    def test_extracts_host_and_method_when_present(self):
        hit = parse_line(_line(request={
            "remote_ip": "1.1.1.1", "uri": "/login", "host": "grafana.example.com",
            "method": "POST",
        }))
        assert hit is not None
        assert (hit.host, hit.method) == ("grafana.example.com", "POST")

    def test_line_without_host_is_still_counted(self):
        hit = parse_line(_line(request={"remote_ip": "1.1.1.1", "uri": "/x"}))
        assert hit is not None and hit.host == ""

    def test_extracts_time_ip_path_and_status(self):
        hit = parse_line(_line())

        assert hit is not None
        assert (hit.ip, hit.path, hit.status) == ("203.0.113.9", "/health", 200)
        assert hit.ts.year == 2026

    def test_query_string_is_dropped_from_the_path(self):
        hit = parse_line(_line(request={"remote_ip": "1.1.1.1", "uri": "/x?token=abc"}))
        assert hit is not None and hit.path == "/x"

    def test_invalid_or_incomplete_lines_are_skipped(self):
        for bad in ("", "not json", "{}", json.dumps({"ts": 1, "request": {}}),
                    _line(status="200")):
            assert parse_line(bad) is None, bad
