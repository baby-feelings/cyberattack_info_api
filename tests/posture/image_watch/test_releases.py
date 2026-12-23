"""リリースの判定（要更新か・勧める版）のテスト。HTTP・DB に触れない。"""
from datetime import date

from app.posture.image_watch.releases import (
    ImageState,
    LatestPatchHistory,
    Release,
    SecurityNotesHistory,
)
from app.posture.image_watch.version import ImageVersion, ReleaseLine


def _v(text: str) -> ImageVersion:
    version = ImageVersion.parse(text)
    assert version is not None
    return version


def _r(version: str, day: int, *, security: bool = False, cves: tuple[str, ...] = ()) -> Release:
    return Release(
        version=_v(version), published_on=date(2026, 12, day), url=f"https://example.com/{version}",
        cves=cves, is_security=security or bool(cves),
    )


GRAFANA = SecurityNotesHistory((
    _r("13.4.1", 22, cves=("CVE-2026-2", "CVE-2026-1")),
    _r("13.3.4", 22, cves=("CVE-2026-2",)),
    _r("13.4.0", 10),
    _r("13.3.3", 5),
))


def test_security_release_makes_the_older_version_outdated():
    result = GRAFANA.assess(_v("13.4.0"))
    assert result.state is ImageState.OUTDATED
    assert result.recommended == "13.4.1"
    assert result.url == "https://example.com/13.4.1"
    assert result.cves == ("CVE-2026-1", "CVE-2026-2")


def test_fixes_released_on_the_same_day_in_another_series_are_ignored():
    # 13.3.4 は、13.4.1 と同じ修正を含む（同じ日に公開）。古いと誤らない
    assert GRAFANA.assess(_v("13.3.4")).state is ImageState.OK


def test_recommends_the_same_series_when_it_has_a_fix():
    assert GRAFANA.assess(_v("13.3.3")).recommended == "13.3.4"


def test_recommends_the_latest_when_the_series_has_no_fix():
    assert GRAFANA.assess(_v("13.2.0")).recommended == "13.4.1"


def test_newer_release_without_security_notes_is_ok():
    history = SecurityNotesHistory((_r("1.1.0", 9), _r("1.0.0", 1)))
    result = history.assess(_v("1.0.0"))
    assert result.state is ImageState.OK
    assert result.recommended is None


def test_same_day_fix_in_the_same_series_is_reported():
    # 公開した日のうちに、同じ系列で緊急の修正が出ることがある（ほかの系列の同日の公開とは違う）
    history = SecurityNotesHistory((_r("1.0.1", 9, security=True), _r("1.0.0", 9)))
    assert history.assess(_v("1.0.0")).state is ImageState.OUTDATED


def test_version_missing_from_the_list_is_not_reported_as_ok():
    # 取得した範囲より古い版・実在しない版は、修正の有無を確かめきれない
    history = SecurityNotesHistory((_r("1.1.0", 9), _r("1.0.0", 1)))
    assert history.assess(_v("0.9.0")).state is ImageState.UNKNOWN


def test_latest_version_is_ok():
    assert GRAFANA.assess(_v("13.4.1")).state is ImageState.OK


def test_latest_patch_history_compares_within_the_major():
    history = LatestPatchHistory((_r("18.4", 1), _r("15.19", 1)))
    outdated = history.assess(_v("15.4"))
    assert (outdated.state, outdated.recommended) == (ImageState.OUTDATED, "15.19")
    assert outdated.cves == ()
    assert history.assess(_v("15.19")).state is ImageState.OK


def test_latest_patch_history_cannot_judge_an_unknown_major():
    assert LatestPatchHistory((_r("18.4", 1),)).assess(_v("9.6")).state is ImageState.UNMONITORED


def test_latest_patch_history_compares_within_the_release_line():
    # Python のように、系列（3.13）ごとに修正版が出る製品では、別の系列を勧めない
    history = LatestPatchHistory((_r("3.15.3", 8), _r("3.13.19", 8)), ReleaseLine.MINOR)
    assert history.assess(_v("3.13.18")).recommended == "3.13.19"
    assert history.assess(_v("3.13.19")).state is ImageState.OK
    assert history.assess(_v("3.12.1")).state is ImageState.UNMONITORED
