"""targetSdk の要件・Java の推奨・本番 DB の版の判定と通知のテスト。"""
import os
from datetime import date
from unittest.mock import MagicMock

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")

import pytest  # noqa: E402
from sqlalchemy.exc import OperationalError  # noqa: E402

from app.core.config import settings  # noqa: E402
from app.runtimes.alerts import find_alerts  # noqa: E402
from app.runtimes.database_version import detect_database_runtime  # noqa: E402
from app.runtimes.enums import Runtime, RuntimeState  # noqa: E402
from app.runtimes.models import RepoRuntime, RuntimeRelease  # noqa: E402
from app.runtimes.notifier import RuntimeAlertNotifier  # noqa: E402
from app.runtimes.status import NEEDS_ACTION_STATES, evaluate, recommended_release  # noqa: E402

TODAY = date(2026, 12, 27)


def _target(cycle, *, pinned=True):
    return evaluate(
        Runtime.ANDROID_TARGET_SDK, cycle, pinned=pinned, releases=[], today=TODAY)


class TestTargetSdk:
    @pytest.mark.parametrize(("cycle", "state"), [
        ("35", RuntimeState.BELOW_REQUIREMENT),
        ("36", RuntimeState.LATEST),
        ("37", RuntimeState.LATEST),
    ])
    def test_compares_with_the_required_level(self, cycle, state):
        assert _target(cycle).state == state
        assert _target(cycle).recommended_cycle == "36"

    def test_below_requirement_needs_action(self):
        assert RuntimeState.BELOW_REQUIREMENT in NEEDS_ACTION_STATES

    def test_alert_key_changes_when_the_requirement_is_raised(self, db_session, monkeypatch):
        db_session.add(RepoRuntime(
            repo_full_name="alice/app", runtime="android_target_sdk", cycle="35",
            source_path="android/app/build.gradle.kts", pinned=True))
        db_session.commit()

        first = [a.key for a in find_alerts(db_session, TODAY)]
        monkeypatch.setattr(settings, "ANDROID_MIN_TARGET_SDK", 37)
        second = [a.key for a in find_alerts(db_session, TODAY)]

        assert first == ["below_requirement:android_target_sdk:35:36"]
        assert second == ["below_requirement:android_target_sdk:35:37"]

        message = RuntimeAlertNotifier(
            [a.as_dict() for a in find_alerts(db_session, TODAY)]).build_message()
        assert "Android targetSdk 35" in message
        assert "37 以上が必要" in message


def test_java_recommends_only_lts():
    releases = [
        RuntimeRelease(runtime="java", cycle=cycle, latest_version=cycle, is_eol=False,
                       is_lts=lts, release_date=date(2025, 1, 1))
        for cycle, lts in (("25", True), ("26", False))
    ]
    assert recommended_release(Runtime.JAVA, releases, TODAY).cycle == "25"


def _db(dialect="postgresql", version="18.7 (abc)", error=None):
    db = MagicMock()
    db.get_bind.return_value.dialect.name = dialect
    db.execute.return_value.scalar.return_value = version
    db.execute.side_effect = error
    return db


class TestDatabaseVersion:
    def test_reads_the_major_version(self):
        found = detect_database_runtime(_db())
        assert (found.runtime, found.cycle, found.pinned) == (Runtime.POSTGRESQL, "18", True)

    def test_skips_other_databases(self):
        assert detect_database_runtime(_db(dialect="sqlite")) is None

    def test_a_query_failure_is_not_fatal(self):
        db = _db(error=OperationalError("SHOW", {}, Exception("x")))
        assert detect_database_runtime(db) is None
        db.rollback.assert_called_once()
