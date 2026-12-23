"""イメージの監視（毎日のクロール）のテスト。保存・起票・通知・失敗の扱い。"""
from datetime import date
from unittest.mock import patch

import httpx
import pytest

from app.core.config import settings
from app.core.github.repo import GitHubRepo
from app.crawler_logs.models import CrawlerLog
from app.posture.image_watch.crawler import ImageWatchIncompleteError, fetch_and_watch_images
from app.posture.image_watch.models import RepoImage
from app.posture.image_watch.releases import Release, SecurityNotesHistory
from app.posture.image_watch.sources import GitHubReleaseSource, ReleaseFetchError
from app.posture.image_watch.version import ImageVersion

_CRAWLER = "app.posture.image_watch.crawler"
_SLACK = "app.core.notifications.slack.send_slack"


def _compose(*images: str) -> str:
    lines = "".join(f"  s{i}:\n    image: {image}\n" for i, image in enumerate(images))
    return f"services:\n{lines}"


def _release(version: str, day: int, *cves: str) -> Release:
    parsed = ImageVersion.parse(version)
    assert parsed is not None
    return Release(parsed, date(2026, 12, day), f"https://example.com/{version}", cves, bool(cves))


HISTORY = SecurityNotesHistory((_release("13.4.1", 22, "CVE-2026-1"), _release("13.4.0", 1)))
NEWER = SecurityNotesHistory((_release("13.4.2", 23, "CVE-2026-2"), *HISTORY.releases))


class World:
    """GitHub・Slack の代わり。files は {リポジトリ: {パス: 内容}}。"""

    def __init__(self) -> None:
        self.files: dict[str, dict[str, str]] = {}
        self.history: SecurityNotesHistory | None = HISTORY
        self.slack_ok = True
        self.issue_ok = True
        self.slack: list[str] = []
        self.issues: list[tuple[str, str]] = []
        self.closed: list[str] = []

    def run(self) -> None:
        def tree(repo: GitHubRepo, branch: str) -> list[str]:
            return list(self.files[repo.full_name])

        def content(repo: GitHubRepo, path: str) -> str:
            return self.files[repo.full_name][path]

        def fetch(source: GitHubReleaseSource, token: str) -> SecurityNotesHistory:
            if self.history is None:
                raise ReleaseFetchError(str(source))
            return self.history

        def create(repo: GitHubRepo, title: str, body: str) -> dict:
            if not self.issue_ok:
                raise httpx.ConnectError("down")
            self.issues.append((repo.full_name, body))
            return {"number": 1}

        def slack(message: str, url: str) -> bool:
            self.slack.append(message)
            return self.slack_ok

        def close(repo: GitHubRepo, number: int) -> dict:
            self.closed.append(repo.full_name)
            return {}

        repos = [{"full_name": name, "default_branch": "main"} for name in self.files]
        with (
            patch(f"{_CRAWLER}.list_target_repos", return_value=repos),
            patch.object(GitHubRepo, "tree", tree),
            patch.object(GitHubRepo, "file_content", content),
            patch.object(GitHubReleaseSource, "fetch", fetch),
            patch.object(
                GitHubRepo, "find_open_issue", lambda repo, title: 1 if self.issues else None,
            ),
            patch.object(GitHubRepo, "create_issue", create),
            patch.object(
                GitHubRepo, "add_issue_comment",
                lambda repo, number, body: self.issues.append((repo.full_name, body)),
            ),
            patch.object(GitHubRepo, "close_issue", close),
            patch(_SLACK, side_effect=slack),
            patch(
                "app.core.notifications.recipients.resolve_admin_recipient",
                return_value=["https://hooks.example.com/x"],
            ),
            patch("app.core.runner.crawler_runner.notify_error"),
        ):
            fetch_and_watch_images(force=True)


@pytest.fixture
def world() -> World:
    w = World()
    w.files = {"alice/web": {"docker-compose.yml": _compose("grafana/grafana:13.4.0")}}
    return w


def _states(db) -> dict[str, str]:
    db.expire_all()
    return {f"{r.repo_full_name} {r.image}:{r.tag}": r.state for r in db.query(RepoImage).all()}


def test_saves_files_an_issue_and_notifies_on_the_first_run(db_session, world):
    world.run()

    row = db_session.query(RepoImage).one()
    assert (row.state, row.recommended_version, row.cve_ids) == (
        "outdated", "13.4.1", ["CVE-2026-1"],
    )
    assert row.source_path == "docker-compose.yml"
    assert row.checked_at is not None
    ((repo, body),) = world.issues
    assert repo == "alice/web"
    assert "13.4.1" in body and "CVE-2026-1" in body
    (message,) = world.slack
    assert "alice/web" in message and "13.4.1" in message


def test_the_same_finding_is_reported_once(db_session, world):
    world.run()
    world.run()
    assert len(world.issues) == 1
    assert len(world.slack) == 1


def test_a_newer_recommendation_is_reported_again(db_session, world):
    world.run()
    world.history = NEWER
    world.run()
    assert len(world.issues) == 2
    assert "13.4.2" in world.slack[1]


def test_slack_failure_is_retried_without_commenting_twice(db_session, world):
    world.slack_ok = False
    world.run()
    world.slack_ok = True
    world.run()
    world.run()
    assert len(world.slack) == 2
    assert len(world.issues) == 1


def test_issue_failure_is_retried_without_notifying_twice(db_session, world):
    world.issue_ok = False
    world.run()
    world.issue_ok = True
    world.run()
    assert len(world.issues) == 1
    assert len(world.slack) == 1


def test_updating_the_image_closes_the_issue(db_session, world):
    world.run()
    world.files["alice/web"] = {"docker-compose.yml": _compose("grafana/grafana:13.4.1")}
    world.run()
    assert _states(db_session) == {"alice/web grafana/grafana:13.4.1": "ok"}
    assert world.closed == ["alice/web"]


def test_fetch_failure_keeps_the_previous_result_and_fails_the_run(db_session, world):
    world.run()
    checked_at = db_session.query(RepoImage).one().checked_at
    world.history = None
    with pytest.raises(ImageWatchIncompleteError):
        world.run()

    assert _states(db_session) == {"alice/web grafana/grafana:13.4.0": "outdated"}
    assert db_session.query(RepoImage).one().checked_at == checked_at
    assert world.closed == []
    statuses = [log.status for log in db_session.query(CrawlerLog).order_by(CrawlerLog.id)]
    assert statuses == ["success", "error"]


def test_never_judged_image_is_unknown_not_ok(db_session, world):
    world.history = None
    with pytest.raises(ImageWatchIncompleteError):
        world.run()
    assert _states(db_session) == {"alice/web grafana/grafana:13.4.0": "unknown"}
    assert db_session.query(RepoImage).one().checked_at is None
    assert world.slack == []


def test_broken_file_does_not_stop_other_repositories(db_session, world):
    world.run()
    world.files = {
        "alice/web": {"docker-compose.yml": "services: ["},
        "alice/api": {"compose.yml": _compose("grafana/grafana:13.4.1")},
    }
    with pytest.raises(ImageWatchIncompleteError, match="alice/web"):
        world.run()
    assert _states(db_session) == {
        "alice/web grafana/grafana:13.4.0": "outdated",  # 読めなかったリポジトリは変えない
        "alice/api grafana/grafana:13.4.1": "ok",
    }


def test_too_large_file_is_a_failure(db_session, world):
    world.files["alice/web"] = {"docker-compose.yml": "#" * 300_001}
    with pytest.raises(ImageWatchIncompleteError):
        world.run()


def test_unmonitored_image_is_notified_once_without_an_issue(db_session, world):
    world.files["alice/web"] = {"docker-compose.yml": _compose("example/tool:latest")}
    world.run()
    world.run()
    assert _states(db_session) == {"alice/web example/tool:latest": "unmonitored"}
    assert len(world.slack) == 1
    assert "example/tool:latest" in world.slack[0]
    assert world.issues == []


def test_vendored_files_are_ignored(db_session, world):
    world.files["alice/web"] = {"node_modules/x/docker-compose.yml": _compose("caddy:2.11.9")}
    world.run()
    assert _states(db_session) == {}


def test_inactive_repositories_are_listed_but_not_reported(db_session, world, monkeypatch):
    monkeypatch.setattr(settings, "INACTIVE_REPOS", "Alice/Web")
    world.run()
    assert _states(db_session) == {"alice/web grafana/grafana:13.4.0": "outdated"}
    assert (world.slack, world.issues) == ([], [])

    # 運用を再開したら、そのときに知らせる
    monkeypatch.setattr(settings, "INACTIVE_REPOS", "")
    world.run()
    assert (len(world.slack), len(world.issues)) == (1, 1)


def test_stopping_a_repository_leaves_its_issue_open(db_session, world, monkeypatch):
    world.run()
    monkeypatch.setattr(settings, "INACTIVE_REPOS", "alice/web")
    world.files["alice/web"] = {}
    world.run()
    assert _states(db_session) == {}
    assert world.closed == []


def test_reads_dockerfiles_as_well_as_compose_files(db_session, world):
    world.files = {"alice/web": {
        "docker-compose.yml": _compose("grafana/grafana:13.4.1"),
        "monitoring/Dockerfile": "FROM grafana/grafana:13.4.0\n",
    }}
    world.run()

    rows = {r.source_path: r.state for r in db_session.query(RepoImage).all()}
    assert rows == {"docker-compose.yml": "ok", "monitoring/Dockerfile": "outdated"}
    ((_, body),) = world.issues
    assert "monitoring/Dockerfile" in body
