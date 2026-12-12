"""Severity（重大度の列挙型）の特性テスト。

リファクタリング前後で、並び順・期限・未知の値の扱いが変わらないことを固定する。
"""
import json

import pytest

from app.core.findings.finding_format import severity_rank
from app.core.findings.severity import SEVERITY_ORDER, Severity


class TestSeverityValues:
    def test_values_are_the_plain_strings_stored_in_db_and_json(self):
        # DB・JSON では今までどおりの文字列のまま（マイグレーション・API の変更なし）
        assert Severity.HIGH == "HIGH"
        assert json.dumps({"s": Severity.CRITICAL}) == '{"s": "CRITICAL"}'
        assert [s.value for s in Severity] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

    def test_order_is_most_severe_first(self):
        assert SEVERITY_ORDER == (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)


class TestParse:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [("CRITICAL", Severity.CRITICAL), ("high", Severity.HIGH), ("Medium", Severity.MEDIUM)],
    )
    def test_parses_case_insensitively(self, raw, expected):
        assert Severity.parse(raw) is expected

    @pytest.mark.parametrize("raw", [None, "", "N/A", "unknown", "ERROR"])
    def test_unknown_values_are_none(self, raw):
        assert Severity.parse(raw) is None


class TestRank:
    def test_rank_is_zero_for_most_severe(self):
        assert [s.rank for s in SEVERITY_ORDER] == [0, 1, 2, 3]

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [("CRITICAL", 0), ("critical", 0), ("LOW", 3), (None, 4), ("unknown", 4), ("N/A", 4)],
    )
    def test_severity_rank_keeps_the_existing_behaviour(self, raw, expected):
        # 未知の値は最後に回す（4）。リファクタリング前と同じ
        assert severity_rank(raw) == expected
