"""CODESCAN（自アプリのコード脆弱性診断）ドメインの Pydantic スキーマ定義。"""
from pydantic import BaseModel, Field

from app.core.schemas import OrmDatetimeModel, SeverityStat
from app.posture.finding_exceptions.schemas import FindingExceptionSummary


class CodeFindingOut(OrmDatetimeModel):
    """コード脆弱性の検知結果の出力スキーマ。

    datetime → ISO 文字列変換は OrmDatetimeModel（app.core.schemas）が
    フィールド列挙なしで自動的に行う。
    """

    repo_full_name: str = Field(description="対象リポジトリ（例: baby-feelings/app-two）")
    file_path: str = Field(description="リポジトリルートからの相対パス")
    line_start: int = Field(description="該当コードの開始行")
    line_end: int = Field(description="該当コードの終了行")
    rule_id: str = Field(description="Semgrep のルールID")
    message: str = Field(description="検知内容の説明")
    severity: str = Field(description="重要度（ERROR/WARNING/INFO）")
    cwe_ids: list[str] = Field(default_factory=list, description="CWE ID一覧（無ければ空配列）")
    owasp_categories: list[str] = Field(
        default_factory=list, description="OWASP カテゴリ一覧（無ければ空配列）",
    )
    code_snippet: str = Field(description="該当コード抜粋")
    cvss_score: float | None = Field(
        None,
        description="CVSS 3.1 基本値（app.codescan.cvss_mapping によるベストエフォート推定。"
        "静的解析結果からの機械的な近似値であり、精度は保証しない）",
    )
    cvss_vector: str | None = Field(None, description="CVSS 3.1 ベクター文字列（同上）")
    tool: str = Field(description="検知したツール（semgrep / crypto / gitleaks / zizmor / iac）")
    # 例外（受容・誤検知・影響なし。Issue #403）。list_codescan が model_copy で付与する
    # 計算フィールド
    exception_key: str | None = Field(
        default=None, description="例外の登録に使う、検知の同一性キー（file_path|rule_id）",
    )
    exception: FindingExceptionSummary | None = Field(
        default=None, description="有効な例外（受容・誤検知・影響なし）。無ければ null",
    )
    detected_at: str = Field(description="初回検知日時（ISO 8601）")
    resolved_at: str | None = Field(None, description="解決日時（未解決なら null）")

    model_config = {"from_attributes": True}


class CodeFindingListResponse(BaseModel):
    """CODESCAN 一覧取得レスポンス（ページネーション付き）。"""

    total: int = Field(description="総件数")
    page: int = Field(description="現在のページ番号")
    per_page: int = Field(description="1ページあたりの件数")
    open_total: int = Field(
        description="対応が必要な検知の件数（未解決かつ例外でない。repo・owner・severity等の絞り込みは反映し、"
        "resolved・include_exceptedの指定には影響されない。statsの件数と同じ基準）",
    )
    data: list[CodeFindingOut] = Field(description="コード脆弱性検知結果一覧")


class RepoStat(BaseModel):
    """リポジトリ別件数（CODESCAN）。"""

    repo_full_name: str
    count: int = Field(description="対応が必要な件数（例外にした検知を除く）")
    excepted_count: int = Field(0, description="例外（受容・影響なしなど）にした未解決の件数")


class ToolStat(BaseModel):
    """検査の種類（ツール）1 つの件数。0 件でも返す（「範囲内で 0 件」を示すため）。"""

    name: str = Field(description="種類の識別子（`CodeFinding.tool` と同じ）")
    label: str = Field(description="画面に出す短い名前")
    description: str = Field(description="何を検査するかの 1 行説明")
    count: int = Field(description="対応が必要な未解決の件数（例外を除く）")
    excepted_count: int = Field(0, description="例外にした未解決の件数")


class CodeFindingStatsResponse(BaseModel):
    """CODESCAN 統計エンドポイントのレスポンス。"""

    total: int = Field(description="対応が必要な未解決の総件数（例外にした検知を除く）")
    excepted_total: int = Field(0, description="例外（受容・影響なしなど）にした未解決の総件数")
    repos: list[RepoStat] = Field(description="リポジトリ別件数（例外のみのリポジトリも含む）")
    severities: list[SeverityStat] = Field(description="重要度別件数")
    tools: list[ToolStat] = Field(
        default_factory=list, description="検査の種類別件数（登録された種類は 0 件でも含む）",
    )


class CodescanCrawlResponse(BaseModel):
    """CODESCAN 手動実行レスポンス。"""

    message: str
