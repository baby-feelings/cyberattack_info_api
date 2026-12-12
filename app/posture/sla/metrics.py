"""対応状況の指標（中央値・未修正の滞留・検証合格率）の計算。

`SlaItem` の一覧から、純粋に計算する（DB を読まない）。平均対応日数（MTTR）は `report.py`。
指標の定義（開始点・終了点・集計期間）は `docs/sla-metrics.md`。
"""
from datetime import datetime
from statistics import median
from typing import TYPE_CHECKING

from app.posture.sla.schemas import SlaAging, SlaAgingBucket, SlaVerification

if TYPE_CHECKING:
    from app.posture.sla.report import SlaItem

# 未修正の滞留の区分（ラベル, 経過日数の上限〈含む〉。None は上限なし）
AGING_BUCKETS: tuple[tuple[str, int | None], ...] = (
    ("7日以内", 7), ("8〜30日", 30), ("31〜90日", 90), ("91日以上", None),
)


def median_days(items: list["SlaItem"]) -> float | None:
    """解決済みの検知の、対応日数の中央値（小数第1位）。解決が0件なら None。

    平均（MTTR）は長期間の放置に引かれるため、典型的な対応の速さを並記する。
    """
    days = [d for item in items if (d := item.days_to_resolve()) is not None]
    return round(median(days), 1) if days else None


def build_aging(items: list["SlaItem"], now: datetime) -> SlaAging:
    """未解決の検知を、検知からの経過日数で区分し、最長の経過日数を求める。"""
    ages = [(now - i.detected_at).days for i in items if i.resolved_at is None]
    counts = [0] * len(AGING_BUCKETS)
    for age in ages:
        for index, (_, upper) in enumerate(AGING_BUCKETS):
            if upper is None or age <= upper:
                counts[index] += 1
                break
    return SlaAging(
        buckets=[
            SlaAgingBucket(label=label, count=count)
            for (label, _), count in zip(AGING_BUCKETS, counts, strict=True)
        ],
        oldest_days=max(ages) if ages else None,
    )


def build_verification(items: list["SlaItem"], cutoff: datetime) -> SlaVerification:
    """検証合格率: 解決した検知のうち、再発しなかった割合。

    - 合格: 集計期間内に解決し、再発の履歴が無い。
    - 不合格: 集計期間内に解決したが再発の履歴がある、または、期間内に再発して未解決。
    再発の記録（`reopened_at`）は、この指標の導入後の再発だけが対象。
    """
    resolved = [i for i in items if i.resolved_at is not None]
    passed = sum(1 for i in resolved if i.reopened_at is None)
    failed = sum(1 for i in resolved if i.reopened_at is not None) + sum(
        1 for i in items
        if i.resolved_at is None and i.reopened_at is not None and i.reopened_at >= cutoff
    )
    total = passed + failed
    return SlaVerification(
        passed=passed, failed=failed,
        pass_rate=round(passed / total * 100, 1) if total else None,
    )
