"""対応期限（SLA）の方針。重要度などから、検知から解決までの目標日数を決める純粋なロジック。"""
from dataclasses import dataclass

from app.core.config import settings
from app.core.config_groups.posture import DEFAULT_SLA_TRIAGE_HOURS
from app.core.findings.severity import Severity


@dataclass(frozen=True)
class SlaPolicy:
    """重要度ごとの対応期限（日）。

    - 期限があるのは CRITICAL・HIGH・MEDIUM。LOW・重要度不明は期限なし
    - CISA KEV に掲載済み（実際に悪用が確認された）検知は、重要度によらず `kev_days` に短縮する
    - 悪意あるパッケージ（`MAL-*`）は重要度が CRITICAL になるため、CRITICAL の期限になる
    - 影響判断の期限（`triage_hours`）は、解決までの期限とは別。CRITICAL と KEV 掲載済みだけに
      つき、検知からこの時間以内に「解決する」か「例外（影響なし・受容・誤検知）を登録する」
    """

    critical_days: int
    high_days: int
    medium_days: int
    kev_days: int
    triage_hours: int = DEFAULT_SLA_TRIAGE_HOURS

    @classmethod
    def from_settings(cls) -> "SlaPolicy":
        """環境変数（`SLA_*`）から方針を作る。"""
        return cls(
            critical_days=settings.SLA_CRITICAL_DAYS,
            high_days=settings.SLA_HIGH_DAYS,
            medium_days=settings.SLA_MEDIUM_DAYS,
            kev_days=settings.SLA_KEV_DAYS,
            triage_hours=settings.SLA_TRIAGE_HOURS,
        )

    def days_for_severity(self, severity: str | None) -> int | None:
        """重要度に応じた対応期限（日）。期限が無い重要度（LOW・不明）は None。"""
        parsed = Severity.parse(severity)
        if parsed is None:
            return None
        return {
            Severity.CRITICAL: self.critical_days,
            Severity.HIGH: self.high_days,
            Severity.MEDIUM: self.medium_days,
        }.get(parsed)

    def deadline_days(self, severity: str | None, *, is_kev: bool = False) -> int | None:
        """検知から解決までの目標日数。KEV 掲載済みは、重要度の期限より短い場合に短縮する。

        重要度が LOW・不明でも、KEV に掲載されていれば `kev_days` の期限がつく。
        """
        by_severity = self.days_for_severity(severity)
        if not is_kev:
            return by_severity
        return self.kev_days if by_severity is None else min(by_severity, self.kev_days)

    def triage_hours_for(self, severity: str | None, *, is_kev: bool = False) -> int | None:
        """検知から影響判断までの目標時間。CRITICAL か KEV 掲載済みだけにつき、他は None。"""
        if is_kev or Severity.parse(severity) is Severity.CRITICAL:
            return self.triage_hours
        return None
