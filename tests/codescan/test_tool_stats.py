"""検査の種類ごとの件数（ToolStatsBuilder）のテスト。"""
from app.codescan.tool_catalog import default_catalog
from app.codescan.tool_stats import ToolStatsBuilder


def _builder() -> ToolStatsBuilder:
    return ToolStatsBuilder(default_catalog())


def test_build_includes_zero_tools() -> None:
    """登録された種類は、0 件でも必ず含める（「範囲内で 0 件」を画面に出すため）。"""
    stats = _builder().build({}, {})
    assert [s.name for s in stats] == ["semgrep", "crypto", "gitleaks", "zizmor", "iac"]
    assert all(s.count == 0 and s.excepted_count == 0 for s in stats)


def test_excepted_count_is_difference() -> None:
    stats = {s.name: s for s in _builder().build({"zizmor": 3}, {"zizmor": 1})}
    assert stats["zizmor"].count == 1
    assert stats["zizmor"].excepted_count == 2


def test_labels_come_from_the_catalog() -> None:
    stats = {s.name: s for s in _builder().build({}, {})}
    assert stats["crypto"].label == "暗号"
    assert stats["crypto"].description


def test_unlisted_tool_rows_are_not_counted() -> None:
    """登録にない種類（古い検知）は、帯に出さない。"""
    stats = _builder().build({"legacy": 5}, {"legacy": 5})
    assert "legacy" not in {s.name for s in stats}
