"""ACCESSPROBE_CRON_HOURS_UTC（アクセスログの集計の実行時刻）の設定検証のテスト（Issue #741）。

Neon（無料枠）は、アクセスが無いと休止する。集計は毎回 DB に書くため、実行回数を増やすほど
compute の消費が増える。時刻の書き間違いに気づかず、意図しない頻度（毎時など）になる事故を防ぐ。
"""
import os

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("GITHUB_USERNAME", "test-github-user")

import pytest  # noqa: E402
from pydantic import ValidationError  # noqa: E402

from app.core.config import Settings  # noqa: E402


def _settings(value: str | None = None) -> Settings:
    extra = {} if value is None else {"ACCESSPROBE_CRON_HOURS_UTC": value}
    return Settings(  # type: ignore[call-arg]
        _env_file=None, DATABASE_URL="sqlite://", API_KEY="k", GITHUB_USERNAME="u", **extra,
    )


class TestAccessProbeCronHours:
    def test_default_is_four_times_a_day_including_the_daily_batch_hour(self):
        """既定は 1 日 4 回。15 時（毎日の収集バッチ。DB が起きている時間帯）を含む。"""
        hours = _settings().ACCESSPROBE_CRON_HOURS_UTC
        assert hours == "3,9,15,21"

    @pytest.mark.parametrize("value", ["15", "0,12", " 3, 9 ,15 ,21 "])
    def test_accepts_comma_separated_hours(self, value):
        assert _settings(value).ACCESSPROBE_CRON_HOURS_UTC == value.replace(" ", "")

    @pytest.mark.parametrize("value", ["", "*", "*/1", "24", "-1", "a", "3,,9", "3;9", "1.5"])
    def test_rejects_anything_but_hours_so_it_never_silently_becomes_hourly(self, value):
        with pytest.raises(ValidationError):
            _settings(value)
