"""通知文面のテスト（外から来た文字列の無害化を含む）。"""
from app.posture.access_probe.notifier import AccessProbeNotifier


def test_message_lists_ok_hits_and_anomalies():
    msg = AccessProbeNotifier(
        [{"ts": "2026-12-08T01:00:00+00:00", "ip": "198.51.100.7", "path": "/.env"}],
        [{"day": "2026-12-07", "kind": "spike", "detail": "120 件"}],
    ).build_message()

    assert "200（成功）" in msg and "/.env" in msg
    assert "探りの急増" in msg and "120 件" in msg


def test_untrusted_text_is_escaped():
    msg = AccessProbeNotifier(
        [{"ts": "t", "ip": "1.2.3.4", "path": "/<!channel>&x"}], [],
    ).build_message()

    assert "<!channel>" not in msg


def test_ok_hits_are_truncated_to_ten():
    hits = [{"ts": "t", "ip": "1.2.3.4", "path": f"/.env{i}"} for i in range(13)]

    assert "ほか 3件" in AccessProbeNotifier(hits, []).build_message()


def test_has_content_only_when_something_to_report():
    assert not AccessProbeNotifier([], []).has_content()
    assert AccessProbeNotifier([], [{"day": "d", "kind": "spike", "detail": "x"}]).has_content()
