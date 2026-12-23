"""`CodeFinding`（CODESCAN の検知結果）の永続化（Upsert・解決済み化・保持期間超過の削除）。

DB 操作をクローラー（走査の組み立て）から分離する。DEPSOPS の `PrLogRepository` と同じく
`Session` を持つクラスにして、呼び出し側は「このリポジトリの検知結果を反映する」と頼むだけにする。
Upsert と保持期間の削除の骨格は `FindingRepository`（DEPSCAN と共通）。
"""
import logging
from dataclasses import dataclass, field
from typing import Any

from app.codescan.models import CodeFinding
from app.core.config import settings
from app.core.db_utils import now_utc
from app.core.findings.finding_repository import FindingRepository
from app.core.types import CrawlerType

logger = logging.getLogger(__name__)

# (repo_full_name, file_path, rule_id, line_start) キー型のエイリアス（Upsertの基準キー）
FindingKey = tuple[str, str, str, int]


@dataclass
class SyncResult:
    """1リポジトリ分の検知結果を反映した結果。"""

    inserted: int = 0
    # 新規挿入されたレコードのスナップショット（GitHub Issue 起票用。DB セッションクローズ後の
    # DetachedInstanceError を避けるため ORM オブジェクトではなく辞書で持つ）
    new_snapshots: list[dict[str, Any]] = field(default_factory=list)
    # 今回の検査で検知されなくなり、解決済みにした件数
    resolved: int = 0


def key_of(record: dict[str, Any]) -> FindingKey:
    """レコードの Upsert の基準キー。"""
    return (record["repo_full_name"], record["file_path"], record["rule_id"], record["line_start"])


class CodeFindingRepository(FindingRepository[CodeFinding]):
    """`CodeFinding` の永続化。"""

    model = CodeFinding
    label = CrawlerType.CODESCAN

    def _retention_days(self) -> int:
        return settings.CODESCAN_RETENTION_DAYS

    def sync(
        self, full_name: str, records: list[dict[str, Any]],
        failed_tools: frozenset[str] = frozenset(),
    ) -> SyncResult:
        """1リポジトリの今回の検査結果を反映する（Upsert + 検知されなくなったものを解決済みに）。

        CODESCAN はリポジトリ単位で全ファイルを検査し直すため、DEPSCAN のような全体横断の差分判定
        ではなく、リポジトリ単位で「今回の結果に含まれない前回の未解決 finding」を解決済みにする。
        今回の検査で失敗したツール（`failed_tools`）の検知は、結果が無いのは失敗のためで、解決した
        わけではないため、解決済みにしない。
        """
        inserted, snapshots = self.upsert(records)
        resolved = self.resolve_stale(full_name, {key_of(r) for r in records}, failed_tools)
        return SyncResult(inserted=inserted, new_snapshots=snapshots, resolved=resolved)

    # --- Upsert の骨格（FindingRepository）に渡す、CODESCAN 固有の部分 ---

    def _key_of_record(self, rec: dict[str, Any]) -> tuple[Any, ...]:
        return key_of(rec)

    def _find_existing(self, rec: dict[str, Any]) -> CodeFinding | None:
        return (
            self._db.query(CodeFinding)
            .filter(
                CodeFinding.repo_full_name == rec["repo_full_name"],
                CodeFinding.file_path == rec["file_path"],
                CodeFinding.rule_id == rec["rule_id"],
                CodeFinding.line_start == rec["line_start"],
            )
            .first()
        )

    def _refresh_open(self, existing: CodeFinding, rec: dict[str, Any]) -> None:
        # 既存の未解決レコード: Semgrepのルール更新等でmessage/severity/CVSSが
        # 変わりうるため、毎回のスキャンで内容を最新化する
        existing.message = rec["message"]
        existing.severity = rec["severity"]
        existing.line_end = rec["line_end"]
        existing.cwe_ids = rec["cwe_ids"]
        existing.owasp_categories = rec["owasp_categories"]
        existing.code_snippet = rec["code_snippet"]
        existing.cvss_score = rec["cvss_score"]
        existing.cvss_vector = rec["cvss_vector"]
        # "tool"キーは既存テストの一部で省略されうるため .get で後方互換を保つ
        # （省略時は既存値を変更しない方が安全だが、Semgrep/gitleaksの実装では
        # 常に付与されるため実運用上は必ず更新される）
        existing.tool = rec.get("tool", existing.tool)

    def resolve_stale(
        self, full_name: str, current_keys: set[FindingKey],
        failed_tools: frozenset[str] = frozenset(),
    ) -> int:
        """1リポジトリについて、今回の検査で検知されなくなった未解決 finding を解決済みにする。

        `failed_tools`（今回の検査で失敗したツール）の finding は、対象外（そのまま未解決）。
        """
        db = self._db
        resolved = 0
        now = now_utc()
        open_findings = (
            db.query(CodeFinding)
            .filter(CodeFinding.repo_full_name == full_name, CodeFinding.resolved_at.is_(None))
            .all()
        )
        for finding in open_findings:
            if finding.tool in failed_tools:
                continue
            key: FindingKey = (
                finding.repo_full_name, finding.file_path, finding.rule_id, finding.line_start,
            )
            if key not in current_keys:
                finding.resolved_at = now
                resolved += 1
        db.commit()
        return resolved
