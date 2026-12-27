"""画面の定数が、バックエンドの定義と一致しているかの確認。"""
import re
from pathlib import Path

from app.runtimes.enums import Runtime
from app.runtimes.status import RECOMMEND_MIN_AGE_DAYS

_CONFIG = (
    Path(__file__).resolve().parents[2]
    / "dashboard/src/components/depscan/runtimes/runtimesConfig.ts"
).read_text(encoding="utf-8")


def test_filter_options_match_the_runtime_definitions():
    options = re.findall(r"\{ value: '([^']+)', label: '([^']+)' \}", _CONFIG)

    assert options == [(r.value, r.label) for r in Runtime]


def test_recommend_min_age_days_matches():
    match = re.search(r"RECOMMEND_MIN_AGE_DAYS = (\d+)", _CONFIG)

    assert match is not None
    assert int(match.group(1)) == RECOMMEND_MIN_AGE_DAYS
