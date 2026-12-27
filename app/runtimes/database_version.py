"""このアプリの本番 DB（PostgreSQL）の版の検出（RUNTIME）。

設定ファイルには書かれない版（マネージドの DB が決める版）を、DB に問い合わせて調べる。
"""
import logging

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.runtimes.detector import DetectedRuntime, to_cycle
from app.runtimes.enums import Runtime

logger = logging.getLogger(__name__)

# 一覧の「設定ファイル」の列に出す、由来の名前
DATABASE_SOURCE = "本番DB（server_version）"


def detect_database_runtime(db: Session) -> DetectedRuntime | None:
    """接続している PostgreSQL の版を返す。PostgreSQL でない・問い合わせに失敗した場合は None。"""
    if db.get_bind().dialect.name != "postgresql":
        return None
    try:
        version = db.execute(text("SHOW server_version")).scalar()
    except SQLAlchemyError as exc:
        db.rollback()
        logger.warning("RUNTIME: failed to get the database version: %s", type(exc).__name__)
        return None
    cycle = to_cycle(Runtime.POSTGRESQL, str(version or ""))
    return DetectedRuntime(Runtime.POSTGRESQL, cycle, DATABASE_SOURCE, True) if cycle else None
