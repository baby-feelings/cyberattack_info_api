"""検査の種類の登録（画面の帯・絞り込みが使う、唯一の一覧）。

種類の名前・ラベル・説明は、各 `Scanner` が持つ。ここは、それを順序つきで束ねるだけで、
種類の一覧を別に持たない（ツールを足したら、`default_scanners` に加えるだけで反映される）。
"""
from collections.abc import Sequence
from dataclasses import dataclass

from app.codescan.scanners import Scanner, default_scanners


@dataclass(frozen=True)
class ScanToolInfo:
    """検査の種類 1 つの表示用の情報。"""

    name: str
    label: str
    description: str


class ScanToolCatalog:
    """登録済みのスキャナーから、検査の種類の一覧を作る。"""

    def __init__(self, scanners: Sequence[Scanner]) -> None:
        self._infos = tuple(ScanToolInfo(s.name, s.label, s.description) for s in scanners)

    def infos(self) -> tuple[ScanToolInfo, ...]:
        """登録順の一覧。"""
        return self._infos

    def names(self) -> frozenset[str]:
        return frozenset(info.name for info in self._infos)

    def require(self, name: str) -> str:
        """登録された名前ならそのまま返し、無ければ `ValueError`（Fail Fast）。"""
        if name not in self.names():
            raise ValueError(f"未登録の検査の種類です: {name}")
        return name


def default_catalog() -> ScanToolCatalog:
    """本番で使うスキャナーからの一覧。"""
    return ScanToolCatalog(default_scanners())
