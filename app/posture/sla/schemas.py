"""脆弱性への対応状況（SLA・MTTR）API の出力スキーマ。"""
from pydantic import BaseModel, Field

from app.core.config_groups.posture import DEFAULT_SLA_TRIAGE_HOURS


class SlaPolicyOut(BaseModel):
    """適用中の対応期限（検知から解決までの目標日数）。"""

    critical_days: int = Field(description="CRITICAL の対応期限（日）")
    high_days: int = Field(description="HIGH の対応期限（日）")
    medium_days: int = Field(description="MEDIUM の対応期限（日）")
    kev_days: int = Field(description="CISA KEV 掲載済みの対応期限（日。重要度によらず短縮）")
    triage_hours: int = Field(
        DEFAULT_SLA_TRIAGE_HOURS,
        description="影響判断の期限（時間）。CRITICAL と KEV 掲載済みが対象",
    )
    excluded_osv_ids: list[str] = Field(
        description="期限の計算から外している OSV ID（例外〈受容など〉にした検知）",
    )


class SlaSummary(BaseModel):
    """全体の件数と平均対応日数。"""

    open_with_deadline: int = Field(description="未解決で、期限がある検知の件数")
    overdue: int = Field(description="そのうち、期限を超えている件数")
    triage_overdue: int = Field(
        0, description="影響判断の期限を超えた件数（未解決で、例外の登録も無いもの）",
    )
    resolved: int = Field(description="集計期間内に解決した件数")
    mttr_days: float | None = Field(
        None, description="平均対応日数（MTTR。検知から解決まで）。解決が0件なら null",
    )
    median_days: float | None = Field(
        None, description="対応日数の中央値（長期の放置に引かれない典型値）。解決が0件なら null",
    )


class SlaSeverityStat(BaseModel):
    """重要度別の件数と平均対応日数。"""

    severity: str = Field(description="重要度（CRITICAL/HIGH/MEDIUM/LOW/N/A）")
    deadline_days: int | None = Field(None, description="対応期限（日）。期限なしは null")
    open: int = Field(description="未解決の件数")
    overdue: int = Field(description="期限超過の件数")
    resolved: int = Field(description="集計期間内に解決した件数")
    mttr_days: float | None = Field(None, description="平均対応日数。解決が0件なら null")


class SlaRepoStat(BaseModel):
    """リポジトリ別の件数と平均対応日数（期限超過が多い順）。"""

    repo_full_name: str
    open: int = Field(description="未解決の件数")
    overdue: int = Field(description="期限超過の件数")
    resolved: int = Field(description="集計期間内に解決した件数")
    mttr_days: float | None = Field(None, description="平均対応日数。解決が0件なら null")


class SlaOverdueItem(BaseModel):
    """期限を超えている検知（超過日数が多い順）。"""

    repo_full_name: str
    package_name: str
    installed_version: str
    osv_id: str
    severity: str | None
    is_kev: bool = Field(description="CISA KEV に掲載済みか（期限が短縮される）")
    is_malicious: bool = Field(description="悪意あるパッケージ（MAL-*）か")
    detected_at: str = Field(description="検知日時（ISO 8601）")
    deadline_days: int = Field(description="適用された対応期限（日）")
    due_at: str = Field(description="期限日時（ISO 8601）")
    overdue_days: int = Field(description="期限を超えた日数")


class SlaTriageItem(BaseModel):
    """影響判断の期限を超えている検知（超過時間が長い順）。"""

    repo_full_name: str
    package_name: str
    installed_version: str
    osv_id: str
    severity: str | None
    is_kev: bool = Field(description="CISA KEV に掲載済みか")
    detected_at: str = Field(description="検知日時（ISO 8601）")
    triage_hours: int = Field(description="適用された影響判断の期限（時間）")
    due_at: str = Field(description="判断の期限日時（ISO 8601）")
    overdue_hours: int = Field(description="期限を超えた時間")


class SlaAgingBucket(BaseModel):
    """未解決の検知の、検知からの経過日数の区分。"""

    label: str = Field(description="区分（例: 7日以内）")
    count: int = Field(description="その区分の未解決の件数")


class SlaAging(BaseModel):
    """未解決の滞留（経過日数の分布と最長）。"""

    buckets: list[SlaAgingBucket]
    oldest_days: int | None = Field(
        None, description="最も長い未解決の経過日数。未解決が0件なら null",
    )


class SlaVerification(BaseModel):
    """検証合格率（解決した検知が再発しなかった割合）。"""

    passed: int = Field(description="合格: 期間内に解決し、再発していない件数")
    failed: int = Field(
        description="不合格: 解決後に再発した件数（期間内に解決、または期間内に再発）",
    )
    pass_rate: float | None = Field(None, description="合格率（%）。対象が0件なら null")


class SlaReportOut(BaseModel):
    """対応状況（SLA・MTTR）のレポート。"""

    generated_at: str = Field(description="集計日時（ISO 8601）")
    mttr_window_days: int = Field(description="MTTR を集計する、解決済みの期間（日）")
    policy: SlaPolicyOut
    summary: SlaSummary
    aging: SlaAging
    verification: SlaVerification
    by_severity: list[SlaSeverityStat]
    by_repo: list[SlaRepoStat]
    overdue: list[SlaOverdueItem]
    triage_overdue: list[SlaTriageItem] = Field(
        default_factory=list,
        description="影響判断の期限を超えた検知（解決も例外の登録も無い CRITICAL・KEV）",
    )
