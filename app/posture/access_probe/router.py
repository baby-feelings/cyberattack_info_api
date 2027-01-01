"""攻撃試行の集計の API（Issue #588。管理者だけ）。

IP・探られたパスは、サーバーの弱点の手がかりになり得るため、管理者用キー
（`X-API-KEY` = `API_KEY`）か、管理者のログインだけに見せる。
"""
from datetime import date, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.auth.admin_trigger import add_task_trigger
from app.auth.api_key import require_api_key_or_session
from app.core.config import settings
from app.core.database import get_db
from app.posture.access_probe.models import AccessProbeDaily
from app.posture.access_probe.scanner import scan_access_log

router = APIRouter(tags=["access-probes"])


def require_admin(user: str | None = Depends(require_api_key_or_session)) -> None:
    """管理者用キー（user=None）か、管理者（`GITHUB_USERNAME`）のログインだけを通す。"""
    if user is not None and user.lower() != settings.GITHUB_USERNAME.lower():
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin only")
admin_router = APIRouter(tags=["admin"])


class AccessProbeDay(BaseModel):
    day: date
    total: int
    probes: int
    paths: dict[str, int]
    ips: dict[str, int]
    ok_hits: int
    review_hits: int


class AccessProbeResponse(BaseModel):
    days: list[AccessProbeDay]


@router.get(
    "/api/access-probes", response_model=AccessProbeResponse,
    dependencies=[Depends(require_admin)],
    summary="攻撃試行（探りアクセス）の日別集計（管理者のみ）",
)
def list_access_probes(
    days: int = Query(30, ge=1, le=90, description="直近の日数（UTC）"),
    db: Session = Depends(get_db),
) -> AccessProbeResponse:
    since = date.today() - timedelta(days=days - 1)
    rows = (
        db.query(AccessProbeDaily).filter(AccessProbeDaily.day >= since)
        .order_by(AccessProbeDaily.day.desc()).all()
    )
    return AccessProbeResponse(days=[
        AccessProbeDay(
            day=r.day, total=r.total, probes=r.probes, paths=r.paths, ips=r.ips,
            ok_hits=len(r.ok_hits), review_hits=len(r.review_hits),
        ) for r in rows
    ])


add_task_trigger(
    admin_router, "/admin/access-probe-scan", name="trigger_access_probe_scan",
    source="ACCESSPROBE",
    run=scan_access_log,
    message="Access probe scan started in background",
    summary="アクセスログの集計を手動実行",
)
