"""イメージの版の読み取りと比較のテスト。"""
import pytest

from app.posture.image_watch.version import ImageVersion, ReleaseLine


def _v(text: str) -> ImageVersion:
    version = ImageVersion.parse(text)
    assert version is not None
    return version


@pytest.mark.parametrize("text", ["latest", "15-alpine", "15", "", "${TAG}", "alpine3.20",
    "2.0.0-rc.1", "2.0.0rc1", "v13.5.0-beta1", "1.0.0-preview", "1.0.0-alpha.2",
])
def test_unpinned_tags_are_not_versions(text):
    assert ImageVersion.parse(text) is None


@pytest.mark.parametrize(("text", "expected"), [
    ("13.4.1", "13.4.1"), ("v3.17.0", "3.17.0"), ("2.11.9-alpine", "2.11.9"), ("15.4", "15.4"),
])
def test_reads_pinned_versions(text, expected):
    assert str(_v(text)) == expected


def test_compares_by_number_not_by_text():
    assert _v("2.9.0") < _v("2.10.0")


def test_security_build_is_newer_than_the_base_version():
    # Grafana は、同じ版の修正を `12.0.1+security-01`（イメージは `-security-01`）で出すことがある
    assert _v("12.0.1") < _v("12.0.1+security-01")
    assert _v("12.0.1-security-01") == _v("v12.0.1+security-01")
    assert str(_v("12.0.1+security-01")) == "12.0.1-security-01"


def test_series_and_major():
    assert _v("13.4.1").series == (13, 4)
    assert _v("13.4.1").line(ReleaseLine.MAJOR) == (13,)


def test_precision_is_the_number_of_parts():
    assert _v("2.11").precision == 2
    assert _v("2.11.9").precision == 3
