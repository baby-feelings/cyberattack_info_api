"""アクセスログを読み、日別の集計を保存し、通知する（毎時。Issue #588）。"""
import logging
from collections import Counter
from collections.abc import Iterator
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.core.db_utils import now_utc
from app.posture.access_probe.aggregate import DaySummary, detect_anomalies, summarize
from app.posture.access_probe.classify import LogHit, parse_line
from app.posture.access_probe.models import AccessProbeDaily
from app.posture.access_probe.notifier import AccessProbeNotifier

logger = logging.getLogger(__name__)

# 急増の比較に使う、直近の日数
_BASELINE_DAYS = 7


def _log_files(path: Path) -> list[Path]:
    """現在のログと、ローテーション済みのログ（`access-<日時>.log`）。無ければ空。"""
    if not path.parent.is_dir():
        return []
    return sorted(
        p for p in path.parent.glob(f"{path.stem}*{path.suffix}*")
        if p.is_file() and p.suffix != ".gz"
    )


def read_hits(path: Path) -> Iterator[LogHit]:
    """ログ（ローテーション分を含む）から、読み取れた行を順に返す。壊れた行は飛ばす。"""
    for file in _log_files(path):
        with file.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                hit = parse_line(line)
                if hit is not None:
                    yield hit


def _store_day(db: Session, day: date, summary: DaySummary) -> AccessProbeDaily:
    """1日分を保存する。

    件数・内訳は、ローテーションで古い行が消えて減る場合は、上書きしない。
    一方、探りへの 200 応答は、件数に関わらず、必ず取り込む（既存のものと、
    （時刻・IP・パス）で突き合わせて足す。通知済みの印は、保つ）。
    """
    row = db.query(AccessProbeDaily).filter_by(day=day).first()
    if row is None:
        row = AccessProbeDaily(
            day=day, total=0, probes=0, paths={}, ips={}, ok_hits=[], ok_notified=0,
            anomaly_notified=False,
        )
        db.add(row)
    known = {(h["ts"], h["ip"], h["path"]) for h in row.ok_hits}
    added = [
        {"ts": h.ts.isoformat(timespec="seconds"), "ip": h.ip, "path": h.path, "notified": False}
        for h in summary.ok_hits
        if (h.ts.isoformat(timespec="seconds"), h.ip, h.path) not in known
    ]
    if added:
        row.ok_hits = [*row.ok_hits, *added]
    if summary.total >= row.total:
        row.total, row.probes = summary.total, summary.probes
        row.paths, row.ips = summary.paths, summary.ips
    row.updated_at = now_utc()
    return row


def _anomalies_for(db: Session, row: AccessProbeDaily) -> list[dict[str, Any]]:
    """完了した1日（前日以前）の異常。直近 7 日と比べる。"""
    previous = [
        r.probes for r in db.query(AccessProbeDaily)
        .filter(AccessProbeDaily.day < row.day,
                AccessProbeDaily.day >= row.day - timedelta(days=_BASELINE_DAYS))
        .all()
    ]
    top = Counter(row.ips).most_common(1)
    found = detect_anomalies(
        today_probes=row.probes, today_top_ip=top[0] if top else None, previous_probes=previous,
        spike_factor=settings.ACCESSPROBE_SPIKE_FACTOR, spike_min=settings.ACCESSPROBE_SPIKE_MIN,
        ip_threshold=settings.ACCESSPROBE_IP_THRESHOLD,
    )
    return [{"day": row.day, "kind": a.kind, "detail": a.detail} for a in found]


def scan_access_log(path: Path | None = None, db: Session | None = None) -> tuple[int, int]:
    """ログを集計して保存し、新しい通知があれば送る。戻り値は（保存した日数, 通知した件数）。"""
    log_path = path or Path(settings.ACCESS_LOG_PATH)
    summaries = summarize(read_hits(log_path))
    if not summaries:
        return 0, 0
    owns_session = db is None
    session = db if db is not None else SessionLocal()
    try:
        rows = {day: _store_day(session, day, s) for day, s in summaries.items()}
        session.flush()
        today = now_utc().date()
        new_ok: list[dict[str, Any]] = []
        anomalies: list[dict[str, Any]] = []
        for day, row in sorted(rows.items()):
            new_ok.extend(h for h in row.ok_hits if not h.get("notified"))
            # 急増・集中は、1日が終わってから（途中の件数では、判定しない）
            if day < today and not row.anomaly_notified:
                anomalies.extend(_anomalies_for(session, row))
        # 通知に成功してから、通知済みにする（失敗したら、次の回に再送する）
        sent = True
        if new_ok or anomalies:
            try:
                sent = AccessProbeNotifier(new_ok, anomalies).send()
            except Exception as exc:
                logger.error("ACCESSPROBE: failed to notify: %s", exc, exc_info=True)
                sent = False
        if sent:
            for day, row in rows.items():
                # JSON 列は、新しいリストを代入して変更を検知させる
                row.ok_hits = [{**h, "notified": True} for h in row.ok_hits]
                row.ok_notified = len(row.ok_hits)
                if day < today:
                    row.anomaly_notified = True
        session.commit()
        return len(rows), len(new_ok) + len(anomalies)
    finally:
        if owns_session:
            session.close()
