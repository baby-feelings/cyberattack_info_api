"""攻撃試行の日別集計（`AccessProbeDaily`）の保存・検索と、通知済みの管理。"""
from collections.abc import Iterable
from datetime import date, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.core.db_utils import now_utc
from app.posture.access_probe.aggregate import DaySummary
from app.posture.access_probe.models import AccessProbeDaily


class AccessProbeRepository:
    """`AccessProbeDaily` テーブルの操作（1つの DB セッションに紐づく。確定は呼び出し側）。"""

    def __init__(self, db: Session) -> None:
        self._db = db

    def store(self, day: date, summary: DaySummary) -> AccessProbeDaily:
        """1日分を保存する。

        件数・内訳は、ローテーションで古い行が消えて減る場合は、上書きしない。
        一方、探りへの 200 応答は、件数に関わらず、必ず取り込む（既存のものと、
        （時刻・IP・パス）で突き合わせて足す。通知済みの印は、保つ）。
        """
        row = self._db.query(AccessProbeDaily).filter_by(day=day).first()
        if row is None:
            row = AccessProbeDaily(
                day=day, total=0, probes=0, paths={}, ips={}, ok_hits=[], ok_notified=0,
                anomaly_notified=False,
            )
            self._db.add(row)
        known = {(h["ts"], h["ip"], h["path"]) for h in row.ok_hits}
        hits = [
            {
                "ts": h.ts.isoformat(timespec="seconds"), "ip": h.ip, "path": h.path,
                "notified": False,
            }
            for h in summary.ok_hits
        ]
        added = [h for h in hits if (h["ts"], h["ip"], h["path"]) not in known]
        if added:
            row.ok_hits = [*row.ok_hits, *added]
        if summary.total >= row.total:
            row.total, row.probes = summary.total, summary.probes
            row.paths, row.ips = summary.paths, summary.ips
        row.updated_at = now_utc()
        return row

    def previous_probes(self, day: date, days: int) -> list[int]:
        """指定した日より前の、直近 `days` 日の探りの件数。"""
        rows = (
            self._db.query(AccessProbeDaily)
            .filter(AccessProbeDaily.day < day, AccessProbeDaily.day >= day - timedelta(days=days))
            .all()
        )
        return [r.probes for r in rows]

    @staticmethod
    def unnotified_ok_hits(row: AccessProbeDaily) -> list[dict[str, Any]]:
        """探りへの 200 応答のうち、まだ通知していないもの。"""
        return [h for h in row.ok_hits if not h.get("notified")]

    @staticmethod
    def mark_notified(rows: Iterable[AccessProbeDaily], today: date) -> None:
        """通知済みにする。急増・集中は、終わった日（`today` より前）だけを済みにする。"""
        for row in rows:
            # JSON 列は、新しいリストを代入して変更を検知させる
            row.ok_hits = [{**h, "notified": True} for h in row.ok_hits]
            row.ok_notified = len(row.ok_hits)
            if row.day < today:
                row.anomaly_notified = True
