"""検査の種類ごとの件数を組み立てる（統計 API の `tools`）。"""
from collections.abc import Mapping

from app.codescan.schemas import ToolStat
from app.codescan.tool_catalog import ScanToolCatalog


class ToolStatsBuilder:
    """登録された種類ごとに、対応が必要な件数と例外の件数を並べる（純粋な組み立て）。"""

    def __init__(self, catalog: ScanToolCatalog) -> None:
        self._catalog = catalog

    def build(
        self, all_counts: Mapping[str, int], action_counts: Mapping[str, int],
    ) -> list[ToolStat]:
        """登録順に返す。件数が 0 でも、登録された種類は必ず含める（登録にない種類は除く）。"""
        stats = []
        for info in self._catalog.infos():
            action = action_counts.get(info.name, 0)
            stats.append(ToolStat(
                name=info.name, label=info.label, description=info.description,
                count=action, excepted_count=all_counts.get(info.name, 0) - action,
            ))
        return stats
