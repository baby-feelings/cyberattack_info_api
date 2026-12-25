"""DB バックアップの設定（送信先の URL・期限）のテスト（Issue #787）。"""
from datetime import date

import pytest
from pydantic import ValidationError

from app.core.config import Settings, settings
from app.jobs.secret_expiry import secret_days_left


def test_upload_url_must_be_https():
    with pytest.raises(ValidationError) as err:
        Settings(DB_BACKUP_UPLOAD_URL="http://example.com/p/tok-9f3a7c/o/")  # type: ignore[call-arg]
    assert "tok-9f3a7c" not in str(err.value)


def test_upload_url_is_not_shown_in_repr():
    s = Settings(DB_BACKUP_UPLOAD_URL="https://example.com/p/tok-9f3a7c/o/")  # type: ignore[call-arg]
    assert "tok-9f3a7c" not in repr(s)
    assert s.DB_BACKUP_UPLOAD_URL.get_secret_value() == "https://example.com/p/tok-9f3a7c/o/"


def test_backup_is_disabled_by_default():
    assert Settings().DB_BACKUP_UPLOAD_URL.get_secret_value() == ""  # type: ignore[call-arg]


def test_expiry_of_upload_url_is_notified(monkeypatch):
    monkeypatch.setattr(settings, "DB_BACKUP_UPLOAD_URL_EXPIRES_ON", "2027-01-10")
    assert secret_days_left(date(2027, 1, 1))["DB_BACKUP_UPLOAD_URL"] == 9


def test_expiry_date_format_is_validated():
    with pytest.raises(ValidationError, match="YYYY-MM-DD"):
        Settings(DB_BACKUP_UPLOAD_URL_EXPIRES_ON="2027/01/10")  # type: ignore[call-arg]
