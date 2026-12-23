"""イメージの監視の API のテスト。"""
from datetime import UTC, datetime
from unittest.mock import patch

from app.auth.session import create_session_token
from app.core.config import settings
from app.posture.image_watch.models import RepoImage

HEADERS = {"X-API-KEY": "test-api-key-for-pytest"}


def _image(repo: str, state: str, image: str = "caddy", **extra) -> RepoImage:
    return RepoImage(
        repo_full_name=repo, source_path="docker-compose.yml", image=image, tag="1.0.0",
        state=state, cve_ids=extra.pop("cve_ids", []), **extra,
    )


def _seed(db) -> None:
    db.add_all([
        _image("alice/web", "ok", checked_at=datetime(2026, 12, 23, tzinfo=UTC)),
        _image("alice/web", "unmonitored", "example/tool"),
        _image("alice/api", "unknown"),
        _image(
            "bob/app", "outdated", recommended_version="1.1.0",
            release_url="https://example.com/1.1.0", cve_ids=["CVE-2026-1"],
        ),
    ])
    db.commit()


def test_requires_auth(client):
    assert client.get("/api/images").status_code == 403


def test_lists_images_with_the_most_urgent_first(client, db_session):
    _seed(db_session)
    body = client.get("/api/images", headers=HEADERS).json()

    assert (body["total"], body["needs_action"]) == (4, 1)
    assert [row["state"] for row in body["data"]] == ["outdated", "unknown", "unmonitored", "ok"]
    first = body["data"][0]
    assert first["repo_full_name"] == "bob/app"
    assert first["recommended_version"] == "1.1.0"
    assert first["cve_ids"] == ["CVE-2026-1"]
    # 通知の内部の記録は返さない
    assert "notified_key" not in first and "issue_key" not in first


def test_session_sees_only_own_repositories(client, db_session):
    _seed(db_session)
    token = create_session_token("alice")
    body = client.get("/api/images", headers={"Authorization": f"Bearer {token}"}).json()
    assert {row["repo_full_name"] for row in body["data"]} == {"alice/web", "alice/api"}
    assert body["needs_action"] == 0


def test_operating_splits_active_and_inactive_repositories(client, db_session, monkeypatch):
    _seed(db_session)
    monkeypatch.setattr(settings, "INACTIVE_REPOS", "Bob/App")

    def get(query: str) -> tuple[set[str], int]:
        body = client.get(f"/api/images{query}", headers=HEADERS).json()
        return {row["repo_full_name"] for row in body["data"]}, body["needs_action"]

    assert get("?operating=active") == ({"alice/web", "alice/api"}, 0)
    assert get("?operating=inactive") == ({"bob/app"}, 1)
    assert get("") == ({"alice/web", "alice/api", "bob/app"}, 1)


def test_manual_crawl_requires_the_admin_key(client):
    assert client.post("/admin/image-watch-crawl").status_code == 403


def test_manual_crawl_runs_in_background(client):
    with patch("app.auth.admin_trigger.run_in_background") as run:
        res = client.post("/admin/image-watch-crawl?force=true", headers=HEADERS)
    assert res.status_code == 202
    assert run.call_args.args[0] == "IMAGEWATCH"
