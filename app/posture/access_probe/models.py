"""攻撃試行の日別集計の ORM モデル。"""
from datetime import date, datetime

from sqlalchemy import JSON, Boolean, Date, DateTime, Integer, text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class AccessProbeDaily(Base):
    """UTC の1日分の集計。ログから再計算できるため、毎時、上書きする。"""

    __tablename__ = "access_probe_daily"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    day: Mapped[date] = mapped_column(Date, nullable=False, unique=True)
    total: Mapped[int] = mapped_column(Integer, nullable=False)
    probes: Mapped[int] = mapped_column(Integer, nullable=False)
    # パス → 件数、IP → 件数（探りだけ。上位）
    paths: Mapped[dict] = mapped_column(JSON, nullable=False)
    ips: Mapped[dict] = mapped_column(JSON, nullable=False)
    # 探りに 200 を返したもの（{"ts","ip","path"} の一覧）と、そのうち通知済みの件数
    ok_hits: Mapped[list] = mapped_column(JSON, nullable=False)
    ok_notified: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # 200 以外の成功・転送（{"ts","ip","path","status","notified"} の一覧）
    review_hits: Mapped[list] = mapped_column(
        JSON, nullable=False, default=list, server_default=text("'[]'"),
    )
    # 急増・集中の通知を済ませたか（1日1回）
    anomaly_notified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
