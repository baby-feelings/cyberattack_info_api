"""稼働中のイメージの報告の受け口と、`main` の宣言との照合のテスト。"""
from datetime import timedelta
from unittest.mock import patch

import pytest
from pydantic import SecretStr, ValidationError

from app.core.config import Settings, settings
from app.core.db_utils import now_utc
from app.posture.image_watch.models import RepoImage, RunningImageReport, RunningState
from app.posture.image_watch.notifier import RunningImageNotifier
from app.posture.image_watch.running import ReportTargets, RunningComparison

TOKEN = "t" * 40
REPO = "alice/web"
PATH = "deploy/docker-compose.yml"
_SLACK = "app.core.notifications.slack.send_slack"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture(autouse=True)
def _tokens(monkeypatch):
    monkeypatch.setattr(
        settings, "RUNNING_IMAGE_REPORT_TOKENS", SecretStr(f"{REPO}:{PATH}={TOKEN}"),
    )


def _body(*images: str) -> dict:
    return {"services": [{"service": f"s{i}", "image": image} for i, image in enumerate(images)]}


def _row(image: str, tag: str, path: str = PATH) -> RepoImage:
    return RepoImage(
        repo_full_name=REPO, source_path=path, image=image, tag=tag, state="ok", cve_ids=[],
    )


def _report(*images: str, age_hours: int = 0) -> RunningImageReport:
    return RunningImageReport(
        repo_full_name=REPO, compose_path=PATH, services=_body(*images)["services"],
        received_at=now_utc() - timedelta(hours=age_hours),
    )


def _compare(rows: list[RepoImage], reports: list[RunningImageReport]) -> None:
    RunningComparison(ReportTargets.from_settings(), reports, now_utc()).apply(rows)


def test_the_target_does_not_show_its_token():
    target = ReportTargets.from_settings().find_by_token(TOKEN)
    assert target is not None and TOKEN not in repr(target)


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer " + "x" * 40},
                                     {"X-API-KEY": "test-api-key-for-pytest"}])
def test_report_without_the_report_token_is_rejected(client, db_session, headers):
    response = client.post("/api/images/running", json=_body("caddy:1"), headers=headers)

    assert response.status_code == 401
    assert db_session.query(RunningImageReport).count() == 0


def test_report_is_rejected_when_no_token_is_configured(client, monkeypatch):
    monkeypatch.setattr(settings, "RUNNING_IMAGE_REPORT_TOKENS", SecretStr(""))
    response = client.post("/api/images/running", json=_body("caddy:1"), headers=AUTH)
    assert response.status_code == 401


def test_report_is_saved_for_the_repository_of_the_token(client, db_session):
    for image in ("caddy:1", "caddy:2"):
        response = client.post("/api/images/running", json=_body(image), headers=AUTH)
        assert response.status_code == 204

    saved = db_session.query(RunningImageReport).one()
    assert (saved.repo_full_name, saved.compose_path) == (REPO, PATH)
    assert saved.services == [{"service": "s0", "image": "caddy:2"}]


@pytest.mark.parametrize("body", [
    {"services": [{"service": "s", "image": "a:1"}] * 51},
    {"services": [{"service": "s", "image": "a" * 201}]},
    {"services": [{"service": "", "image": "a:1"}]},
    {},
])
def test_report_over_the_limits_is_rejected(client, body):
    assert client.post("/api/images/running", json=body, headers=AUTH).status_code == 422


@pytest.mark.parametrize("value", [
    "alice/web=" + TOKEN, f"alice/web:{PATH}=short", f"web:{PATH}={TOKEN}",
    f"alice/web:{PATH}={TOKEN},bob/api:compose.yml={TOKEN}",
])
def test_bad_token_settings_stop_startup_without_showing_the_value(value):
    with pytest.raises(ValidationError) as error:
        Settings(RUNNING_IMAGE_REPORT_TOKENS=value)  # type: ignore[call-arg]
    assert TOKEN not in str(error.value) and "short" not in str(error.value)


def test_compare_marks_match_mismatch_and_not_running():
    rows = [_row("caddy", "2.0"), _row("grafana/grafana", "13.0"), _row("redis", "7")]
    report = _report("docker.io/library/caddy:2.0", "grafana/grafana:12.0")

    _compare(rows, [report])

    assert [(r.running_state, r.running_tag) for r in rows] == [
        (RunningState.MATCH, "2.0"), (RunningState.MISMATCH, "12.0"),
        (RunningState.NOT_RUNNING, None),
    ]


@pytest.mark.parametrize("reports", [[], [_report("caddy:2.0", age_hours=37)]])
def test_compare_marks_stale_when_there_is_no_recent_report(reports):
    rows = [_row("caddy", "2.0")]
    _compare(rows, reports)
    assert rows[0].running_state == RunningState.STALE


def test_compare_ignores_files_that_are_not_reported_on():
    row = _row("caddy", "2.0", "docker-compose.dev.yml")
    row.running_state, row.running_notified_key = "mismatch", "mismatch:1"

    _compare([row], [])

    assert (row.running_state, row.running_notified_key) == (None, None)


def test_the_same_difference_is_notified_only_once():
    row = _row("caddy", "2.0")

    def notify() -> int:
        _compare([row], [_report("caddy:1.0")])
        with patch(_SLACK, return_value=True) as slack:
            RunningImageNotifier([row], ["https://hooks.example"]).send()
        return slack.call_count

    assert (notify(), notify()) == (1, 0)
    _compare([row], [_report("caddy:2.0")])
    assert row.running_notified_key is None


def test_list_api_returns_the_running_state(client, db_session):
    row = _row("caddy", "2.0")
    row.running_state, row.running_tag = "mismatch", "1.0"
    db_session.add(row)
    db_session.commit()

    headers = {"X-API-KEY": "test-api-key-for-pytest"}
    data = client.get("/api/images", headers=headers).json()["data"]

    assert (data[0]["running_state"], data[0]["running_tag"]) == ("mismatch", "1.0")


@pytest.mark.parametrize("image", [
    "caddy:<!channel>", "caddy:1\n2", "caddy:" + "1" * 129, "<https://evil|click>", "caddy :1",
])
def test_report_with_a_value_that_is_not_an_image_name_is_rejected(client, db_session, image):
    response = client.post("/api/images/running", json=_body(image), headers=AUTH)

    assert response.status_code == 422
    assert db_session.query(RunningImageReport).count() == 0


@pytest.mark.parametrize("image", [
    "caddy:2.11.9-alpine", "ghcr.io/o/app:v1", "localhost:5000/app", "deploy-api",
    "caddy@sha256:" + "a" * 64, "sha256:" + "b" * 64,
])
def test_report_accepts_real_image_names(client, image):
    assert client.post("/api/images/running", json=_body(image), headers=AUTH).status_code == 204


def test_the_notice_escapes_slack_markup():
    row = _row("caddy", "2.0")
    row.running_state, row.running_tag = "mismatch", "<!channel>"

    message = RunningImageNotifier([row], []).build_message()

    assert "<!channel>" not in message and "&lt;!channel&gt;" in message
