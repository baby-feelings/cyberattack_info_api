"""製品のリリースの取得元（Strategy）。"""
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import date
from typing import Any

import httpx

from app.core.github.api import DEFAULT_TIMEOUT, MAX_PER_PAGE, GitHubApi
from app.core.net.retry import request_with_retry
from app.posture.image_watch.releases import (
    LatestPatchHistory,
    Release,
    ReleaseHistory,
    SecurityNotesHistory,
)
from app.posture.image_watch.version import ImageVersion
from app.runtimes.eol_client import ENDOFLIFE_URL, parse_iso_date

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_SECURITY_RE = re.compile(r"\bsecurity\b", re.IGNORECASE)
# GitHub の prerelease の印が付いていない、試験版のタグ
_PRERELEASE_TAG_RE = re.compile(r"\d-?(?:alpha|beta|rc|preview)", re.IGNORECASE)


class ReleaseFetchError(Exception):
    """リリース情報を取得できなかった（使えるリリースが 0 件のときも含む）。"""


class ReleaseSource(ABC):
    """製品のリリースの取得元。"""

    def fetch(self, token: str) -> ReleaseHistory:
        """リリースの一覧を取得する。

        Raises:
            ReleaseFetchError: 取得・解釈できない、または使えるリリースが 1 件も無い
                （0 件を「問題なし」と扱わないため、失敗にする）
        """
        try:
            history = self._load(token)
        except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise ReleaseFetchError(f"{self}: {type(exc).__name__}") from exc
        if not history.releases:
            raise ReleaseFetchError(f"{self}: no usable releases")
        return history

    @abstractmethod
    def _load(self, token: str) -> ReleaseHistory:
        """取得と変換。失敗は例外のまま返す（`fetch` がまとめて扱う）。"""


@dataclass(frozen=True)
class GitHubReleaseSource(ReleaseSource):
    """GitHub Releases（リリースノートに、セキュリティ修正の有無が書かれる）。"""

    repo: str

    def _load(self, token: str) -> ReleaseHistory:
        with GitHubApi(token) as api:
            response = api.get(f"/repos/{self.repo}/releases", params={"per_page": MAX_PER_PAGE})
        releases = (self._to_release(item) for item in response.json())
        return SecurityNotesHistory(tuple(r for r in releases if r is not None))

    @staticmethod
    def _to_release(item: dict[str, Any]) -> Release | None:
        """安定版のリリースだけを変換する。試験版・下書き・版の読めないものは None。"""
        tag = item["tag_name"]
        version = ImageVersion.parse(tag)
        published_on = parse_iso_date(item["published_at"])
        if (
            item["draft"] or item["prerelease"] or _PRERELEASE_TAG_RE.search(tag)
            or version is None or published_on is None
        ):
            return None
        notes = item["body"] or ""
        cves = tuple(sorted({c.upper() for c in _CVE_RE.findall(notes)}))
        return Release(
            version=version,
            published_on=published_on,
            url=item["html_url"],
            cves=cves,
            is_security=bool(cves) or _SECURITY_RE.search(notes) is not None,
        )


@dataclass(frozen=True)
class EndOfLifeSource(ReleaseSource):
    """endoflife.date（メジャー版ごとの最新だけが分かる）。"""

    product: str

    def _load(self, token: str) -> ReleaseHistory:
        url = ENDOFLIFE_URL.format(product=self.product)
        response = request_with_retry(
            lambda: httpx.get(url, timeout=DEFAULT_TIMEOUT, follow_redirects=True),
        )
        releases = (self._to_release(item) for item in response.json()["result"]["releases"])
        return LatestPatchHistory(tuple(r for r in releases if r is not None))

    @staticmethod
    def _to_release(item: dict[str, Any]) -> Release | None:
        latest = item.get("latest") or {}
        version = ImageVersion.parse(str(latest.get("name", "")))
        if version is None:
            return None
        return Release(
            version=version,
            published_on=parse_iso_date(latest.get("date")) or date.min,
            url=latest.get("link") or "",
        )
