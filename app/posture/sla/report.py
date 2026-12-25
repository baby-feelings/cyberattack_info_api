"""検知（DEPSCAN）から、対応状況（期限超過・MTTR）のレポートを組み立てる。"""
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from app.core.db_utils import as_utc, now_utc
from app.depscan.api.filters import DepscanListFilter
from app.depscan.api.priority import fetch_kev_map
from app.depscan.models import DependencyFinding
from app.posture.finding_exceptions.matching import exception_map, key_of_finding
from app.posture.finding_exceptions.models import KIND_DEPENDENCY
from app.posture.sla.items import UNKNOWN_SEVERITY, SlaItem, SlaItems
from app.posture.sla.metrics import build_aging, build_verification
from app.posture.sla.policy import SlaPolicy
from app.posture.sla.schemas import SlaPolicyOut, SlaReportOut


def _to_items(
    rows: list[DependencyFinding], policy: SlaPolicy,
    kev_cve_ids: set[str], excepted: set[tuple[str, str]],
) -> list[SlaItem]:
    """ORM の検知を、期限つきの `SlaItem` にする。

    例外（受容など。`excepted` は (リポジトリ, 同一性キー)）にした未解決の検知は含めない
    （対応が要らないため、期限超過に数えない。解決済みは、対応にかかった日数として残す）。
    """
    items = []
    for row in rows:
        if row.resolved_at is None and (
            row.repo_full_name, key_of_finding(KIND_DEPENDENCY, row),
        ) in excepted:
            continue
        is_kev = any(cve in kev_cve_ids for cve in row.cve_ids)
        items.append(SlaItem(
            repo_full_name=row.repo_full_name,
            package_name=row.package_name,
            installed_version=row.installed_version,
            osv_id=row.osv_id,
            severity=(row.severity or UNKNOWN_SEVERITY).upper(),
            is_kev=is_kev,
            detected_at=as_utc(row.detected_at),
            resolved_at=as_utc(row.resolved_at) if row.resolved_at else None,
            deadline_days=policy.deadline_days(row.severity, is_kev=is_kev),
            reopened_at=as_utc(row.reopened_at) if row.reopened_at else None,
            triage_hours=policy.triage_hours_for(row.severity, is_kev=is_kev),
        ))
    return items


def _excepted_osv_ids(
    open_rows: list[DependencyFinding], excepted: set[tuple[str, str]],
) -> set[str]:
    """期限の計算から外している（例外にした未解決の）検知の OSV ID。"""
    return {
        row.osv_id for row in open_rows
        if (row.repo_full_name, key_of_finding(KIND_DEPENDENCY, row)) in excepted
    }


def build_report(
    db: Session,
    flt: DepscanListFilter,
    policy: SlaPolicy,
    *,
    window_days: int,
    now: datetime | None = None,
) -> SlaReportOut:
    """対応状況のレポートを作る。

    未解決の検知すべてと、直近 `window_days` 日以内に解決した検知を対象にする
    （MTTR を直近の傾向にするため。古い解決済みは含めない）。
    `flt` はオーナー・運用状態・リポジトリの絞り込みで、セッション認証時は本人所有に絞った
    ものを渡す。`resolved` の指定は、このレポート自身が決めるため使わない。
    """
    now = now or now_utc()
    cutoff = now - timedelta(days=window_days)

    base = flt.apply(db.query(DependencyFinding))
    open_rows = base.filter(DependencyFinding.resolved_at.is_(None)).all()
    resolved_rows = base.filter(DependencyFinding.resolved_at >= cutoff).all()
    rows = [*open_rows, *resolved_rows]

    kev_cve_ids = set(fetch_kev_map(db, rows))
    excepted = set(exception_map(db, KIND_DEPENDENCY, {r.repo_full_name for r in rows}))
    items = _to_items(rows, policy, kev_cve_ids, excepted)
    collection = SlaItems(items)

    return SlaReportOut(
        generated_at=now.isoformat(),
        mttr_window_days=window_days,
        policy=SlaPolicyOut(
            critical_days=policy.critical_days,
            high_days=policy.high_days,
            medium_days=policy.medium_days,
            kev_days=policy.kev_days,
            triage_hours=policy.triage_hours,
            excluded_osv_ids=sorted(_excepted_osv_ids(open_rows, excepted)),
        ),
        summary=collection.summary(now),
        aging=build_aging(items, now),
        verification=build_verification(items, cutoff),
        by_severity=collection.by_severity(policy, now),
        by_repo=collection.by_repo(now),
        overdue=collection.overdue(now),
        triage_overdue=collection.triage_overdue(now),
    )
