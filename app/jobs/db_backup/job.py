"""毎日のバックアップのジョブ（ダンプ → 送信。記録と失敗の通知は `CrawlJob`）。"""
import tempfile
from pathlib import Path

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.db_utils import now_utc
from app.core.runner.crawler_runner import CrawlCounters, CrawlJob
from app.core.types import CrawlerType
from app.jobs.db_backup.dumper import dump_database
from app.jobs.db_backup.uploader import upload_backup

# 送るファイル名の先頭（どの DB の控えか。DB の置き場所を変えたら、ここを直す）
_FILE_PREFIX = "neon"


class DbBackupJob(CrawlJob):
    """DB を一時ファイルへ書き出して送る。一時ファイルは、成否に関係なく消える。"""

    crawler_type = CrawlerType.DBBACKUP

    def execute(self, db: Session, counters: CrawlCounters) -> None:
        # 日時を名前に入れて、前の世代を上書きしない
        name = f"{_FILE_PREFIX}-{now_utc():%Y%m%d-%H%M%S}.dump"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / name
            dump_database(settings.DATABASE_URL, path)
            upload_backup(settings.DB_BACKUP_UPLOAD_URL.get_secret_value(), name, path)

    def after_success(self, counters: CrawlCounters) -> None:
        """成功は通知しない（毎日のことなので、記録だけ残す）。"""


def run_db_backup(*, force: bool = False) -> tuple[int, ...]:
    """バックアップを1回実行する。"""
    return DbBackupJob().run(force=force)
