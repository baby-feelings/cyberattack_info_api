"""言語・実行環境の最新版とサポート期限の取得（RUNTIME）。

取得元は次のとおり（Android の targetSdk は取得元がなく、設定値で判定する）。

- Python・Node.js・Gradle・Kotlin・Java・PostgreSQL: endoflife.date の公開 API
  （系列ごとの最新版・サポート終了日・LTS）
- Android Gradle Plugin: Google Maven の一覧（安定版の系列ごとの最新版。期限の情報はない）
- Flutter・Dart: Flutter 公式のリリース情報（`releases_linux.json`）。Flutter・Dart には
  サポート終了日が定められていないため、系列ごとの最新版と公開日だけを取る。Dart の版は、
  Flutter の各リリースに同梱される Dart SDK の版から求める
"""
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from functools import partial

import httpx
from defusedxml import ElementTree

from app.runtimes.enums import Runtime

logger = logging.getLogger(__name__)

_TIMEOUT = 30.0
ENDOFLIFE_URL = "https://endoflife.date/api/v1/products/{product}/"
_FLUTTER_RELEASES_URL = (
    "https://storage.googleapis.com/flutter_infra_release/releases/releases_linux.json"
)

# 識別子 → endoflife.date の製品名
_ENDOFLIFE_PRODUCTS = {
    Runtime.PYTHON: "python",
    Runtime.NODEJS: "nodejs",
    Runtime.GRADLE: "gradle",
    Runtime.KOTLIN: "kotlin",
    Runtime.JAVA: "eclipse-temurin",
    Runtime.POSTGRESQL: "postgresql",
}

_AGP_METADATA_URL = (
    "https://dl.google.com/dl/android/maven2/com/android/application/"
    "com.android.application.gradle.plugin/maven-metadata.xml"
)
# 使っているかの判定に不要な、古い AGP の系列は保存しない
_AGP_MIN_MAJOR = 7
# 安定版だけ（`9.7.0-alpha01` `9.6.0-rc01` は除く）
_STABLE_VERSION_RE = re.compile(r"(\d{1,4})\.(\d{1,4})\.(\d{1,4})")

# 古すぎる系列（Flutter・Dart の 1.x・2.x）は、使っているかの判定に不要なため保存しない
_MIN_MAJOR = 3

# ISO 8601 の日付部分（`YYYY-MM-DD`）の長さ
_ISO_DATE_LENGTH = 10

_VERSION_RE = re.compile(r"v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})")


@dataclass(frozen=True)
class ReleaseInfo:
    """バージョン系列1つ分の、最新版とサポート期限。"""

    runtime: str
    cycle: str
    latest_version: str
    release_date: date | None
    eol_date: date | None
    is_eol: bool
    is_lts: bool


def parse_iso_date(value: object) -> date | None:
    """`2026-10-09` や `2026-10-23T19:02:25Z` の先頭10文字を日付にする。読めなければ None。"""
    if not isinstance(value, str) or len(value) < _ISO_DATE_LENGTH:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def fetch_endoflife(runtime: Runtime, client: httpx.Client) -> list[ReleaseInfo]:
    """endoflife.date から、系列ごとの最新版・サポート期限を取得する。"""
    product = _ENDOFLIFE_PRODUCTS[runtime]
    resp = client.get(ENDOFLIFE_URL.format(product=product))
    resp.raise_for_status()
    releases = resp.json().get("result", {}).get("releases", [])
    infos = []
    for item in releases:
        cycle, latest = item.get("name"), (item.get("latest") or {}).get("name")
        if not cycle or not latest:
            continue
        infos.append(ReleaseInfo(
            runtime=runtime,
            cycle=str(cycle),
            latest_version=str(latest),
            release_date=parse_iso_date(item.get("releaseDate")),
            eol_date=parse_iso_date(item.get("eolFrom")),
            is_eol=bool(item.get("isEol")),
            is_lts=bool(item.get("isLts")),
        ))
    return infos


def fetch_flutter_and_dart(client: httpx.Client) -> list[ReleaseInfo]:
    """Flutter 公式のリリース情報から、Flutter・Dart の系列ごとの最新版を求める（stable のみ）。"""
    resp = client.get(_FLUTTER_RELEASES_URL)
    resp.raise_for_status()
    # 系列 → (最新版のタプル, 最新版の文字列, 系列の最初の公開日)
    latest: dict[tuple[str, str], tuple[tuple[int, int, int], str, date | None]] = {}
    for release in resp.json().get("releases", []):
        if release.get("channel") != "stable":
            continue
        released = parse_iso_date(release.get("release_date"))
        for runtime, version in (
            (Runtime.FLUTTER, release.get("version")),
            (Runtime.DART, release.get("dart_sdk_version")),
        ):
            match = _VERSION_RE.match(str(version or ""))
            if not match or int(match.group(1)) < _MIN_MAJOR:
                continue
            numbers = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
            key = (runtime, f"{numbers[0]}.{numbers[1]}")
            current = latest.get(key)
            # 公開日は、系列の最初のリリースの日（最新のパッチの日ではない）。推奨の系列の判定で
            # 「公開から十分に経った系列か」を見るため、パッチが出るたびに新しくならないようにする
            first_released = min(
                (d for d in (released, current[2] if current else None) if d), default=None,
            )
            if current is None or numbers > current[0]:
                latest[key] = (numbers, ".".join(map(str, numbers)), first_released)
            else:
                latest[key] = (current[0], current[1], first_released)
    return [
        ReleaseInfo(
            runtime=runtime, cycle=cycle, latest_version=version, release_date=released,
            eol_date=None, is_eol=False, is_lts=False,
        )
        for (runtime, cycle), (_, version, released) in sorted(latest.items())
    ]


def fetch_agp(client: httpx.Client) -> list[ReleaseInfo]:
    """Google Maven の一覧から、AGP の安定版の系列ごとの最新版を求める。"""
    resp = client.get(_AGP_METADATA_URL)
    resp.raise_for_status()
    latest: dict[tuple[int, int], tuple[int, int, int]] = {}
    for element in ElementTree.fromstring(resp.text).iter("version"):
        match = _STABLE_VERSION_RE.fullmatch((element.text or "").strip())
        if not match or int(match.group(1)) < _AGP_MIN_MAJOR:
            continue
        numbers = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
        latest[numbers[:2]] = max(numbers, latest.get(numbers[:2], numbers))
    return [
        ReleaseInfo(
            runtime=Runtime.AGP, cycle=f"{major}.{minor}",
            latest_version=".".join(map(str, numbers)), release_date=None,
            eol_date=None, is_eol=False, is_lts=False,
        )
        for (major, minor), numbers in sorted(latest.items())
    ]


def fetch_all_releases() -> list[ReleaseInfo]:
    """全ての言語・実行環境の最新版・サポート期限を取得する。

    取得元ごとに失敗を切り分け、一部が失敗しても、取れたものは返す（失敗した分は、
    DB に前回までの内容が残る）。全て失敗した場合は、最後の例外を送出する。
    """
    infos: list[ReleaseInfo] = []
    last_error: Exception | None = None
    with httpx.Client(timeout=_TIMEOUT, follow_redirects=True) as client:
        sources: list[tuple[str, Callable[[], list[ReleaseInfo]]]] = [
            (
                f"endoflife.date {product}",
                partial(fetch_endoflife, runtime, client),
            )
            for runtime, product in _ENDOFLIFE_PRODUCTS.items()
        ]
        sources.append(("Flutter releases", partial(fetch_flutter_and_dart, client)))
        sources.append(("Google Maven AGP", partial(fetch_agp, client)))
        for name, fetch in sources:
            try:
                infos.extend(fetch())
            # ElementTree の解析エラーは SyntaxError の派生
            except (httpx.HTTPError, ValueError, SyntaxError) as exc:
                logger.error("RUNTIME: failed to fetch %s: %s", name, exc)
                last_error = exc
    if not infos and last_error is not None:
        raise last_error
    return infos
