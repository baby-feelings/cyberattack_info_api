"""DEPSCAN の SBOM エクスポート API ルーター（Issue #133）。

GET /api/depscan/export  – 検知結果・依存の全量を CycloneDX 1.5 / SPDX 2.3 形式で出力する

認証は一覧（`app.depscan.api.router`）と同じく、`X-API-KEY` またはセッショントークンを受け付ける。
"""
import json
import logging
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.auth.api_key import require_api_key_or_session
from app.core.database import get_db
from app.core.findings.owner_scope import is_owned_by
from app.depscan.export.sbom import build_cyclonedx_sbom, build_spdx_sbom
from app.depscan.models import DependencyFinding, RepoDependency
from app.posture.finding_exceptions.matching import exception_map
from app.posture.finding_exceptions.models import KIND_DEPENDENCY
from app.posture.finding_exceptions.vex import analysis_by_finding

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/depscan", tags=["depscan"])

# SBOM形式ごとのメディアタイプ（各ツールがContent-Typeで形式を判別できるように、
# 標準JSONではなくSBOM専用のメディアタイプを明示する）
_SBOM_MEDIA_TYPES = {
    "cyclonedx": "application/vnd.cyclonedx+json",
    "spdx": "application/spdx+json",
}


@router.get(
    "/export",
    summary="DEPSCAN検知結果をSBOM形式でエクスポート",
    description="指定リポジトリの検知結果をCycloneDX 1.5またはSPDX 2.3形式でエクスポートする"
    "（Issue #133）。パッケージ識別にはpurl（Package URL）を使用する。SPDXはコア仕様に"
    "脆弱性を表現する概念が無いためパッケージ一覧のみを返す（脆弱性はCycloneDX形式か"
    "GET /api/depscan で確認する）。content=inventory を指定すると、脆弱性の有無にかかわらず"
    "使っている依存の全量を含める（既定の content=findings は検知された依存のみ）。",
)
def export_depscan_sbom(
    db: Annotated[Session, Depends(get_db)],
    forced_owner: Annotated[str | None, Depends(require_api_key_or_session)],
    repo: str = Query(..., description="対象リポジトリ（例: owner/repo）"),
    format: Literal["cyclonedx", "spdx"] = Query("cyclonedx", description="出力形式"),
    resolved: bool | None = Query(None, description="解決状態で絞り込み（未指定なら全件）"),
    content: Literal["findings", "inventory"] = Query(
        "findings",
        description="findings=検知された依存のみ（既定）／inventory=使っている依存の全量",
    ),
) -> Response:
    """指定リポジトリのDEPSCAN検知結果をSBOM形式でエクスポートする。"""
    if forced_owner is not None and not is_owned_by(repo, forced_owner):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only export repositories you own.",
        )

    query = db.query(DependencyFinding).filter(DependencyFinding.repo_full_name == repo)
    if resolved is not None:
        if resolved:
            query = query.filter(DependencyFinding.resolved_at.is_not(None))
        else:
            query = query.filter(DependencyFinding.resolved_at.is_(None))
    findings = query.all()

    # 全量モードでは、保存済みの依存の全量（repo_dependencies）を並べて渡す
    inventory: list[RepoDependency] | None = None
    if content == "inventory":
        inventory = (
            db.query(RepoDependency)
            .filter(RepoDependency.repo_full_name == repo)
            .order_by(
                RepoDependency.ecosystem, RepoDependency.package_name, RepoDependency.version,
            )
            .all()
        )

    # 例外（受容など）のある脆弱性には、CycloneDX の analysis（VEX の状態）を埋め込む（Issue #403）
    analysis = analysis_by_finding(exception_map(db, KIND_DEPENDENCY, {repo}).values())
    sbom = (
        build_spdx_sbom(repo, findings, inventory) if format == "spdx"
        else build_cyclonedx_sbom(repo, findings, inventory, analysis)
    )

    logger.info(
        "export_depscan_sbom: repo=%s, format=%s, content=%s, resolved=%r, "
        "findings=%d, inventory=%s",
        repo, format, content, resolved, len(findings),
        len(inventory) if inventory is not None else "-",
    )
    return Response(content=json.dumps(sbom), media_type=_SBOM_MEDIA_TYPES[format])
