"""設定の部品（`app.core.config_groups`）の構成のテスト。

`Settings` は、ドメイン別の部品を多重継承して作る。pydantic は、同じフィールドが複数の部品に
あっても、エラーにせず、先の部品の定義を採る。気づかないまま既定値が食い違う事故を防ぐため、
フィールドが重複しないこと、`Settings` が全部の部品を含むことを固定する。
"""
from itertools import combinations

import pytest

from app.core.config import Settings
from app.core.config_groups import (
    AuthSettings,
    CoreSettings,
    CrawlerSettings,
    DefenseSettings,
    GitHubSettings,
    PostureSettings,
)

GROUPS = [
    CoreSettings, CrawlerSettings, GitHubSettings, AuthSettings, PostureSettings, DefenseSettings,
]


def test_no_field_is_defined_in_two_groups() -> None:
    for a, b in combinations(GROUPS, 2):
        shared = set(a.model_fields) & set(b.model_fields)
        assert not shared, f"{a.__name__} と {b.__name__} に、同じ設定がある: {sorted(shared)}"


def test_settings_includes_every_group_field() -> None:
    expected = {name for group in GROUPS for name in group.model_fields}
    assert set(Settings.model_fields) == expected


@pytest.mark.parametrize("group", GROUPS)
def test_every_group_is_part_of_settings(group: type) -> None:
    assert issubclass(Settings, group)
