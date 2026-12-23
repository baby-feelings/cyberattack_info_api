"""DEPSOPS の判定結果（PrAction・DepsopsResult）のテスト。"""
from app.depsops.result import DepsopsResult, PrAction


def _item(number: int) -> dict:
    return {"repo_full_name": "u/r", "pr_number": number}


class TestPrAction:
    def test_values_match_db_and_api_strings(self):
        """値は、DB・API の既存の文字列と同じであること。"""
        assert [a.value for a in PrAction] == ["merged", "flagged", "closed"]


class TestDepsopsResult:
    def test_add_sorts_items_by_action(self):
        result = DepsopsResult()
        result.add(PrAction.MERGED, _item(1))
        result.add(PrAction.FLAGGED, _item(2))
        assert result.merged == [_item(1)]
        assert result.flagged == [_item(2)]

    def test_extend_sums_every_field(self):
        total = DepsopsResult(merged=[_item(1)], error_count=1)
        total.extend(DepsopsResult(
            merged=[_item(2)], flagged=[_item(3)], resolved=[_item(4)], error_count=2,
        ))
        assert total == DepsopsResult(
            merged=[_item(1), _item(2)], flagged=[_item(3)], resolved=[_item(4)], error_count=3,
        )

    def test_instances_do_not_share_lists(self):
        DepsopsResult().add(PrAction.MERGED, _item(1))
        assert DepsopsResult().merged == []

    def test_mark_visibility_only_on_judged_items(self):
        """公開範囲は、判定した PR だけに付ける（解消済みの PR は、履歴を消すだけ）。"""
        result = DepsopsResult(merged=[_item(1)], flagged=[_item(2)], resolved=[_item(3)])
        result.mark_visibility("private")
        assert [i.get("repo_visibility") for i in (
            *result.merged, *result.flagged, *result.resolved,
        )] == ["private", "private", None]

    def test_has_records(self):
        assert not DepsopsResult(error_count=1).has_records
        assert DepsopsResult(resolved=[_item(1)]).has_records
