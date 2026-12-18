"""app.posture.sla.policy（重要度・KEV から対応期限を決める方針）のテスト。"""
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.posture.sla.policy import SlaPolicy

POLICY = SlaPolicy(critical_days=7, high_days=30, medium_days=90, kev_days=7)


class TestDaysForSeverity:
    @pytest.mark.parametrize(
        ("severity", "expected"),
        [("CRITICAL", 7), ("HIGH", 30), ("MEDIUM", 90), ("critical", 7)],
    )
    def test_severities_with_a_deadline(self, severity, expected):
        assert POLICY.days_for_severity(severity) == expected

    @pytest.mark.parametrize("severity", ["LOW", "N/A", "", None, "UNKNOWN"])
    def test_low_and_unknown_have_no_deadline(self, severity):
        assert POLICY.days_for_severity(severity) is None


class TestDeadlineDays:
    def test_without_kev_uses_the_severity_deadline(self):
        assert POLICY.deadline_days("HIGH") == 30

    def test_kev_shortens_a_longer_deadline(self):
        assert POLICY.deadline_days("MEDIUM", is_kev=True) == 7
        assert POLICY.deadline_days("HIGH", is_kev=True) == 7

    def test_kev_never_extends_a_shorter_deadline(self):
        policy = SlaPolicy(critical_days=3, high_days=14, medium_days=60, kev_days=7)
        assert policy.deadline_days("CRITICAL", is_kev=True) == 3

    def test_kev_gives_a_deadline_even_to_low_or_unknown(self):
        assert POLICY.deadline_days("LOW", is_kev=True) == 7
        assert POLICY.deadline_days(None, is_kev=True) == 7

    def test_low_without_kev_has_no_deadline(self):
        assert POLICY.deadline_days("LOW") is None


class TestTriageHours:
    """影響判断の期限（Issue #708）: CRITICAL と KEV 掲載済みだけ、短い期限がつく。"""

    def test_critical_has_the_triage_deadline(self):
        assert POLICY.triage_hours_for("CRITICAL", is_kev=False) == 72

    def test_kev_has_it_regardless_of_severity(self):
        assert POLICY.triage_hours_for("LOW", is_kev=True) == 72
        assert POLICY.triage_hours_for(None, is_kev=True) == 72

    @pytest.mark.parametrize("severity", ["HIGH", "MEDIUM", "LOW", "N/A", None])
    def test_others_have_none(self, severity):
        assert POLICY.triage_hours_for(severity, is_kev=False) is None

    def test_is_configurable(self):
        policy = SlaPolicy(critical_days=7, high_days=30, medium_days=90, kev_days=7,
                           triage_hours=24)
        assert policy.triage_hours_for("CRITICAL", is_kev=False) == 24

    def test_from_settings_defaults_to_72_hours(self):
        assert SlaPolicy.from_settings().triage_hours == 72


class TestFromSettings:
    def test_defaults(self):
        policy = SlaPolicy.from_settings()

        assert (policy.critical_days, policy.high_days, policy.medium_days) == (7, 30, 90)
        assert policy.kev_days == 7

    def test_reads_overrides(self):
        with patch("app.posture.sla.policy.settings") as mock_settings:
            mock_settings.SLA_CRITICAL_DAYS = 3
            mock_settings.SLA_HIGH_DAYS = 14
            mock_settings.SLA_MEDIUM_DAYS = 60
            mock_settings.SLA_KEV_DAYS = 3
            policy = SlaPolicy.from_settings()

        assert (policy.critical_days, policy.high_days, policy.medium_days) == (3, 14, 60)


class TestSettingsValidation:
    def _settings(self, **overrides):
        return Settings(DATABASE_URL="sqlite://", API_KEY="k", **overrides)  # type: ignore[call-arg]

    def test_rejects_a_deadline_below_one_day(self):
        with pytest.raises(ValidationError):
            self._settings(SLA_CRITICAL_DAYS=0)
        with pytest.raises(ValidationError):
            self._settings(SLA_KEV_DAYS=-1)

    def test_rejects_a_triage_deadline_below_one_hour(self):
        with pytest.raises(ValidationError):
            self._settings(SLA_TRIAGE_HOURS=0)

    def test_accepts_one_day(self):
        assert self._settings(SLA_HIGH_DAYS=1).SLA_HIGH_DAYS == 1


def test_triage_hours_default_is_a_single_shared_value():
    """影響判断の期限の既定値は 1 か所（定数）に置き、設定・方針・スキーマが同じ値を使う。"""
    from app.core.config_groups.posture import DEFAULT_SLA_TRIAGE_HOURS, PostureSettings
    from app.posture.sla.policy import SlaPolicy
    from app.posture.sla.schemas import SlaPolicyOut

    assert PostureSettings().SLA_TRIAGE_HOURS == DEFAULT_SLA_TRIAGE_HOURS
    assert SlaPolicy(7, 30, 90, 7).triage_hours == DEFAULT_SLA_TRIAGE_HOURS
    assert SlaPolicyOut.model_fields["triage_hours"].default == DEFAULT_SLA_TRIAGE_HOURS
