"""CODESCAN 一覧 API の絞り込み条件（`ExceptableFindingFilter` のサブクラス）。"""
from typing import Any

from fastapi import HTTPException, Query
from sqlalchemy.orm import Query as SaQuery

from app.codescan.models import CodeFinding
from app.codescan.tool_catalog import default_catalog
from app.core.findings.operating_status import OperatingQuery
from app.posture.finding_exceptions.filters import ExceptableFindingFilter, include_excepted_query
from app.posture.finding_exceptions.models import KIND_CODE


class CodescanListFilter(ExceptableFindingFilter):
    """CODESCAN 一覧のクエリパラメータ（リポジトリ・オーナー・重要度・解決状態・CVSS 下限）。"""

    model = CodeFinding
    kind = KIND_CODE

    def __init__(
        self,
        repo: str | None = Query(None, description="リポジトリ名絞り込み（例: owner/repo）"),
        owner: str | None = Query(
            None, description="リポジトリオーナー絞り込み（例: baby-feelings）"
        ),
        severity: str | None = Query(None, description="重要度絞り込み（ERROR/WARNING/INFO）"),
        resolved: bool | None = Query(None, description="解決状態で絞り込み（未指定なら全件）"),
        min_cvss: float | None = Query(
            None, ge=0, le=10, description="CVSS基本値の下限値で絞り込み"
        ),
        tool: str | None = Query(
            None, description="検査の種類で絞り込み（semgrep/crypto/gitleaks/zizmor/iac）",
        ),
        operating: OperatingQuery = "all",
        include_excepted: bool = include_excepted_query(),
    ) -> None:
        super().__init__(repo, owner, severity, resolved, operating, include_excepted)
        self.min_cvss = min_cvss
        # 登録にない種類は、早めに 422 で断る（Fail Fast）
        try:
            self.tool = default_catalog().require(tool) if tool is not None else None
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    def apply(self, query: SaQuery[Any]) -> SaQuery[Any]:
        query = super().apply(query)
        if self.min_cvss is not None:
            query = query.filter(CodeFinding.cvss_score >= self.min_cvss)
        if self.tool is not None:
            query = query.filter(CodeFinding.tool == self.tool)
        return query
