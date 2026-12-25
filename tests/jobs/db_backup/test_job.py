"""バックアップの定期ジョブ（記録・通知・一時ファイル）のテスト（Issue #787）。"""
import re
from unittest.mock import MagicMock

import pytest
from pydantic import SecretStr

from app.core.config import settings
from app.crawler_logs.models import CrawlerLog
from app.jobs.db_backup import BackupError, job

UPLOAD_URL = "https://h.example.com/p/tok-9f3a7c/o/"


@pytest.fixture
def fakes(monkeypatch):
    """ダンプ・送信・通知を差し替える。ダンプは、中身のあるファイルを作る。"""
    monkeypatch.setattr(settings, "DB_BACKUP_UPLOAD_URL", SecretStr(UPLOAD_URL))
    fake = MagicMock()
    fake.dump.side_effect = lambda url, destination: destination.write_bytes(b"PGDMP")
    monkeypatch.setattr(job, "dump_database", fake.dump)
    monkeypatch.setattr(job, "upload_backup", fake.upload)
    monkeypatch.setattr("app.core.runner.crawler_runner.notify_success", fake.success)
    monkeypatch.setattr("app.core.runner.crawler_runner.notify_error", fake.error)
    return fake


def _logs(db_session):
    return db_session.query(CrawlerLog).filter(CrawlerLog.crawler_type == "DBBACKUP").all()


def test_success_records_log_and_does_not_notify(db_session, fakes):
    job.run_db_backup(force=True)

    assert [log.status for log in _logs(db_session)] == ["success"]
    base, name, source = fakes.upload.call_args.args
    assert base == UPLOAD_URL
    assert re.fullmatch(r"neon-\d{8}-\d{6}\.dump", name)
    fakes.success.assert_not_called()
    fakes.error.assert_not_called()


def test_dump_failure_skips_upload_and_notifies(db_session, fakes):
    fakes.dump.side_effect = BackupError("pg_dump が失敗しました")

    with pytest.raises(BackupError):
        job.run_db_backup(force=True)

    fakes.upload.assert_not_called()
    fakes.error.assert_called_once()
    assert [log.status for log in _logs(db_session)] == ["error"]


@pytest.mark.parametrize("upload_error", [None, BackupError("HTTP 403")])
def test_temporary_file_is_removed(db_session, fakes, upload_error):
    seen = []

    def upload(base, name, source):
        seen.append(source)
        assert source.read_bytes() == b"PGDMP"
        if upload_error:
            raise upload_error

    fakes.upload.side_effect = upload

    if upload_error:
        with pytest.raises(BackupError):
            job.run_db_backup(force=True)
    else:
        job.run_db_backup(force=True)

    assert seen and not seen[0].exists()
