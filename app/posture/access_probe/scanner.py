"""アクセスログを読み、日別の集計を保存し、通知する（Issue #588）。"""
import logging
from collections import Counter
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.core.db_utils import now_utc
from app.posture.access_probe.aggregate import detect_anomalies, summarize
from app.posture.access_probe.log_reader import read_hits
from app.posture.access_probe.models import AccessProbeDaily
from app.posture.access_probe.notifier import AccessProbeNotifier
from app.posture.access_probe.repository import AccessProbeRepository

logger = logging.getLogger(__name__)

# 急増の比較に使う、直近の日数
_BASELINE_DAYS = 7


def _anomalies_for(
    repository: AccessProbeRepository, row: AccessProbeDaily,
) -> list[dict[str, Any]]:
    """完了した1日（前日以前）の異常。直近 7 日と比べる。"""
    top = Counter(row.ips).most_common(1)
    found = detect_anomalies(
        today_probes=row.probes, today_top_ip=top[0] if top else None,
        previous_probes=repository.previous_probes(row.day, _BASELINE_DAYS),
        spike_factor=settings.ACCESSPROBE_SPIKE_FACTOR, spike_min=settings.ACCESSPROBE_SPIKE_MIN,
        ip_threshold=settings.ACCESSPROBE_IP_THRESHOLD,
    )
    return [{"day": row.day, "kind": a.kind, "detail": a.detail} for a in found]


def _notify(
    new_ok: list[dict[str, Any]], new_review: list[dict[str, Any]],
    anomalies: list[dict[str, Any]],
) -> bool:
    """新しい通知があれば送る。通知済みにしてよければ True（送るものが無いときも True）。"""
    if not new_ok and not new_review and not anomalies:
        return True
    try:
        return AccessProbeNotifier(new_ok, anomalies, review_hits=new_review).send()
    except Exception as exc:
        logger.error("ACCESSPROBE: failed to notify: %s", exc, exc_info=True)
        return False


def scan_access_log(path: Path | None = None, db: Session | None = None) -> tuple[int, int]:
    """ログを集計して保存し、新しい通知があれば送る。戻り値は（保存した日数, 通知した件数）。"""
    log_path = path or Path(settings.ACCESS_LOG_PATH)
    summaries = summarize(read_hits(log_path), grafana_prefix=settings.GRAFANA_HOST_PREFIX)
    if not summaries:
        return 0, 0
    owns_session = db is None
    session = db if db is not None else SessionLocal()
    try:
        repository = AccessProbeRepository(session)
        rows = [repository.store(day, summary) for day, summary in sorted(summaries.items())]
        session.flush()
        today = now_utc().date()
        new_ok = [h for row in rows for h in repository.unnotified_ok_hits(row)]
        new_review = [h for row in rows for h in repository.unnotified_review_hits(row)]
        # 急増・集中は、1日が終わってから（途中の件数では、判定しない）
        anomalies = [
            a for row in rows if row.day < today and not row.anomaly_notified
            for a in _anomalies_for(repository, row)
        ]
        # 通知に成功してから、通知済みにする（失敗したら、次の回に再送する）
        if _notify(new_ok, new_review, anomalies):
            repository.mark_notified(rows, today)
        session.commit()
        return len(rows), len(new_ok) + len(new_review) + len(anomalies)
    finally:
        if owns_session:
            session.close()
