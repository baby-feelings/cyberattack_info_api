"""リリースの取得元と、製品の対応表のテスト。"""
from datetime import date
from unittest.mock import patch

import httpx
import pytest

from app.posture.image_watch.catalog import IMAGE_CATALOG
from app.posture.image_watch.reference import ImageReference
from app.posture.image_watch.releases import ImageState
from app.posture.image_watch.sources import EndOfLifeSource, GitHubReleaseSource, ReleaseFetchError
from app.posture.image_watch.version import ImageVersion, ReleaseLine

URL = "https://example.com/releases"


def _gh(tag: str, body: str | None = "", **extra) -> dict:
    return {
        "tag_name": tag, "body": body, "html_url": f"https://github.com/x/y/releases/tag/{tag}",
        "published_at": "2026-12-22T10:00:00Z", "draft": False, "prerelease": False, **extra,
    }


def _get(payload, status: int = 200):
    response = httpx.Response(status, json=payload, request=httpx.Request("GET", URL))
    return patch("app.posture.image_watch.sources.GitHubApi.get", return_value=response)


class TestGitHubReleaseSource:
    def _fetch(self, payload):
        with _get(payload):
            return GitHubReleaseSource("x/y").fetch("token")

    def test_reads_versions_dates_and_cves(self):
        history = self._fetch([
            _gh("v1.2.3", "Fixes CVE-2026-111943 and cve-2026-111943, CVE-2026-22222"),
        ])
        (release,) = history.releases
        assert str(release.version) == "1.2.3"
        assert release.published_on == date(2026, 12, 22)
        assert release.cves == ("CVE-2026-111943", "CVE-2026-22222")
        assert release.is_security

    @pytest.mark.parametrize(("body", "expected"), [
        ("* [SECURITY] fix", True), ("Security fixes", True), ("bug fixes", False), (None, False),
    ])
    def test_security_word_marks_a_security_release(self, body, expected):
        assert self._fetch([_gh("1.0.0", body)]).releases[0].is_security is expected

    def test_skips_drafts_prereleases_and_unreadable_tags(self):
        history = self._fetch([
            _gh("2.0.0", prerelease=True), _gh("1.9.0", draft=True), _gh("nightly"),
            _gh("2.0.0-rc.1"), _gh("1.0.0"),
        ])
        assert [str(r.version) for r in history.releases] == ["1.0.0"]

    @pytest.mark.parametrize("payload", [[], {"message": "x"}, [_gh("nightly")]])
    def test_no_usable_release_is_a_failure(self, payload):
        # 0 件を「問題なし」と扱わない
        with pytest.raises(ReleaseFetchError):
            self._fetch(payload)

    def test_http_error_is_a_failure(self):
        with patch(
            "app.posture.image_watch.sources.GitHubApi.get", side_effect=httpx.ConnectError("x"),
        ), pytest.raises(ReleaseFetchError):
            GitHubReleaseSource("x/y").fetch("token")


class TestEndOfLifeSource:
    def _fetch(self, payload):
        response = httpx.Response(200, json=payload, request=httpx.Request("GET", URL))
        with patch("app.posture.image_watch.sources.httpx.get", return_value=response):
            return EndOfLifeSource("postgresql").fetch("token")

    def test_reads_the_latest_of_each_major(self):
        history = self._fetch({"result": {"releases": [
            {"name": "15", "latest": {"name": "15.19", "date": "2026-11-12", "link": URL}},
            {"name": "14", "latest": None},
        ]}})
        result = history.assess(ImageVersion((15, 4)))
        assert (result.state, result.recommended, result.url) == (
            ImageState.OUTDATED, "15.19", URL,
        )

    def test_products_with_a_minor_release_line_stay_in_the_same_line(self):
        response = httpx.Response(200, request=httpx.Request("GET", URL), json={
            "result": {"releases": [
                {"name": "3.15", "latest": {"name": "3.15.3", "date": "2026-12-08", "link": URL}},
                {"name": "3.13", "latest": {"name": "3.13.19", "date": "2026-12-20", "link": URL}},
            ]},
        })
        with patch("app.posture.image_watch.sources.httpx.get", return_value=response):
            history = EndOfLifeSource("python", ReleaseLine.MINOR).fetch("token")
        assert history.assess(ImageVersion((3, 13, 18))).recommended == "3.13.19"

    def test_unexpected_response_is_a_failure(self):
        with pytest.raises(ReleaseFetchError):
            self._fetch({"result": {}})


class TestImageCatalog:
    @pytest.mark.parametrize("text", [
        "grafana/grafana:13.4.1", "prom/prometheus:v3.17.0", "prom/node-exporter:v1.13.1",
        "caddy:2.11.9-alpine", "ghcr.io/zaproxy/zaproxy:2.17.0", "postgres:15.4-alpine",
        "python:3.13.18-slim@sha256:168d3a5d",
    ])
    def test_monitors_pinned_known_images(self, text):
        assert IMAGE_CATALOG.find(ImageReference.parse(text)) is not None

    @pytest.mark.parametrize("text", [
        "example/unknown:1.0.0", "caddy:latest", "caddy:2.11", "postgres:15-alpine",
        "python:3.13-slim", "python:${VERSION}",
    ])
    def test_unknown_or_unpinned_images_are_not_monitored(self, text):
        assert IMAGE_CATALOG.find(ImageReference.parse(text)) is None
