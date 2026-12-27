"""`DependencyFinding`（DEPSCAN の検知結果）の永続化（Upsert・解決済み化・保持期間超過の削除）。

DB 操作をクローラー（ジョブの組み立て）から分離する。DEPSOPS の `PrLogRepository`、CODESCAN の
`CodeFindingRepository` と同じく `Session` を持つクラスにして、呼び出し側は「今回の検知結果を
反映する」と頼むだけにする。Upsert と保持期間の削除の骨格は `FindingRepository`（CODESCAN と共通）。
"""
import logging
from dataclasses import dataclass, field
from typing import Any

from app.core.config import settings
from app.core.db_utils import now_utc
from app.core.findings.finding_repository import FindingRepository
from app.core.types import CrawlerType
from app.depscan.models import DependencyFinding

logger = logging.getLogger(__name__)

# (repo_full_name, ecosystem, package_name, osv_id) キー型のエイリアス
FindingKey = tuple[str, str, str, str]


@dataclass
class SyncResult:
    """今回の検知結果を反映した結果。"""

    inserted: int = 0
    # 新規挿入されたレコードのスナップショット（Slack 通知・Issue 起票用。DB セッションクローズ後の
    # DetachedInstanceError を避けるため ORM オブジェクトではなく辞書で持つ）
    new_snapshots: list[dict[str, Any]] = field(default_factory=list)
    # 今回の検査で検知されなくなり、解決済みにした件数
    resolved: int = 0
    # 今回1件以上解決したリポジトリ（Issue クローズ判定が必要なリポジトリの絞り込み用）
    resolved_repos: set[str] = field(default_factory=set)


def key_of(record: dict[str, Any]) -> FindingKey:
    """レコードの Upsert の基準キー。"""
    return (record["repo_full_name"], record["ecosystem"], record["package_name"], record["osv_id"])


class DependencyFindingRepository(FindingRepository[DependencyFinding]):
    """`DependencyFinding` の永続化。"""

    model = DependencyFinding
    label = CrawlerType.DEPSCAN

    def _retention_days(self) -> int:
        return settings.DEPSCAN_RETENTION_DAYS

    def sync(
        self, records: list[dict[str, Any]], repo_owner_prefix: str | None = None,
        keep_repos: set[str] | None = None,
    ) -> SyncResult:
        """今回の検知結果を反映する（Upsert + 検知されなくなったものを解決済みに）。

        Args:
            repo_owner_prefix: 指定した場合、解決済み化の対象をそのオーナーのリポジトリに限る
                （オンデマンドの個人スキャンが、無関係な他リポジトリの未解決レコードまで
                誤って解決済みにしないため）。
            keep_repos: 今回読めなかったリポジトリ。未解決のまま残す。
        """
        inserted, snapshots = self.upsert(records)
        resolved, resolved_repos = self.resolve_stale(
            {key_of(r) for r in records}, repo_owner_prefix=repo_owner_prefix,
            keep_repos=keep_repos,
        )
        return SyncResult(inserted, snapshots, resolved, resolved_repos)

    # --- Upsert の骨格（FindingRepository）に渡す、DEPSCAN 固有の部分 ---

    def _key_of_record(self, rec: dict[str, Any]) -> tuple[Any, ...]:
        return key_of(rec)

    def _find_existing(self, rec: dict[str, Any]) -> DependencyFinding | None:
        return (
            self._db.query(DependencyFinding)
            .filter(
                DependencyFinding.repo_full_name == rec["repo_full_name"],
                DependencyFinding.ecosystem == rec["ecosystem"],
                DependencyFinding.package_name == rec["package_name"],
                DependencyFinding.osv_id == rec["osv_id"],
            )
            .first()
        )

    def _on_reopen(self, existing: DependencyFinding) -> None:
        # 再発した日時を残す（検証合格率の計算に使う）
        existing.reopened_at = now_utc()

    def _refresh_open(self, existing: DependencyFinding, rec: dict[str, Any]) -> None:
        # 既存の未解決レコード: 到達可能性はソースコードの変化を反映するため、
        # repo_visibilityはリポジトリの公開設定変更を反映するため、cve_idsは
        # OSV側のalias追加を反映するため、毎回のスキャンで更新する
        # （他のフィールドは安定しているため更新しない）
        existing.reachability = rec.get("reachability")
        existing.repo_visibility = rec.get("repo_visibility")
        existing.cve_ids = rec.get("cve_ids", [])
        # 修正版は、新たに判明した（レジストリからの補完を含む）場合のみ反映する。
        # 一時的にレジストリを引けなかった回に空で上書きしてしまわないようにするため
        if rec.get("fixed_versions"):
            existing.fixed_versions = rec["fixed_versions"]

    def resolve_stale(
        self, current_keys: set[FindingKey], repo_owner_prefix: str | None = None,
        keep_repos: set[str] | None = None,
    ) -> tuple[int, set[str]]:
        """今回のスキャンで検知されなくなった未解決 Finding を解決済みにする。

        Args:
            repo_owner_prefix: 指定した場合、`"{prefix}/"` から始まるリポジトリのみを
                対象にする（オンデマンドの個人スキャンが、無関係な他リポジトリの
                未解決レコードまで誤って解決済みにしてしまわないようにするため）。
            keep_repos: 今回読めなかったリポジトリ。検知の有無が分からないので触らない。

        Returns:
            (解決件数, 今回1件以上解決した repo_full_name の集合)。
            後者は DEPSCAN_ISSUES.close_resolved が「Issue クローズ判定が必要な
            リポジトリ」を絞り込むために使う（何も解決していないリポジトリを
            毎回チェックする無駄を避けるため）。
        """
        resolved = 0
        affected_repos: set[str] = set()
        now = now_utc()
        query = self._db.query(DependencyFinding).filter(DependencyFinding.resolved_at.is_(None))
        if repo_owner_prefix is not None:
            query = query.filter(DependencyFinding.repo_full_name.like(f"{repo_owner_prefix}/%"))
        open_findings = query.all()
        for finding in open_findings:
            key: FindingKey = (
                finding.repo_full_name, finding.ecosystem, finding.package_name, finding.osv_id,
            )
            if key not in current_keys and finding.repo_full_name not in (keep_repos or set()):
                finding.resolved_at = now
                resolved += 1
                affected_repos.add(finding.repo_full_name)
        self._db.commit()
        return resolved, affected_repos
