"""TAXII で配信するコレクションの定義（KEV・OSV）と、その中のオブジェクトの取得。"""
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from app.kev.models import Vulnerability
from app.kev.stix import build_stix_vulnerability as build_kev_stix_vulnerability
from app.kev.stix import stix_vulnerability_id as kev_stix_vulnerability_id
from app.osv.models import OsvVulnerability
from app.osv.stix import build_stix_vulnerability as build_osv_stix_vulnerability
from app.osv.stix import stix_vulnerability_id as osv_stix_vulnerability_id


@dataclass(frozen=True)
class CollectionSpec:
    """TAXIIコレクション1件の定義（モデル・STIXへの変換・単体取得をドメインごとに差し替える）。"""

    collection_id: str
    title: str
    description: str
    # 配信するORMモデル（`updated_at` 列を持つこと）
    model: type[Any]
    # モデル1件 -> STIXオブジェクト
    build: Callable[[Any], dict[str, Any]]
    # (db, object_id) -> STIXオブジェクト（見つからなければNone）
    get_object: Callable[[Session, str], dict[str, Any] | None]

    def query_objects(
        self, db: Session, added_after: datetime | None, limit: int,
    ) -> list[dict[str, Any]]:
        """更新の古い順に、STIXオブジェクトの一覧を取得する。"""
        query = db.query(self.model)
        if added_after is not None:
            query = query.filter(self.model.updated_at > added_after)
        items = query.order_by(self.model.updated_at.asc()).limit(limit).all()
        return [self.build(item) for item in items]


def _get_kev_object(db: Session, object_id: str) -> dict[str, Any] | None:
    """KEVコレクションのobject単体取得（既存ロジックをそのまま移植）。

    STIXオブジェクトIDはCVE IDのuuid5ハッシュ（決定論的だが一方向）のため、
    逆引きにはCVE ID一覧との照合が必要。KEVカタログの規模（数千件程度）では
    線形走査でも実用上問題ない。
    """
    cve_ids = [row[0] for row in db.query(Vulnerability.cve_id).all()]
    matched = next((c for c in cve_ids if kev_stix_vulnerability_id(c) == object_id), None)
    if matched is None:
        return None
    item = db.query(Vulnerability).filter(Vulnerability.cve_id == matched).first()
    assert item is not None  # noqa: S101  # matchedはcve_ids一覧から取得したため必ず存在する（型の絞り込み）
    return build_kev_stix_vulnerability(item)


def _get_osv_object(db: Session, object_id: str) -> dict[str, Any] | None:
    """OSVコレクションのobject単体取得。

    STIXオブジェクトIDは(osv_id, ecosystem, package_name)のuuid5ハッシュのため、
    逆引きには全組み合わせとの照合が必要（KEVと同じ線形走査方式）。
    """
    rows = db.query(
        OsvVulnerability.osv_id, OsvVulnerability.ecosystem, OsvVulnerability.package_name,
    ).all()
    matched = next(
        (row for row in rows if osv_stix_vulnerability_id(*row) == object_id), None,
    )
    if matched is None:
        return None
    osv_id, ecosystem, package_name = matched
    item = (
        db.query(OsvVulnerability)
        .filter(
            OsvVulnerability.osv_id == osv_id,
            OsvVulnerability.ecosystem == ecosystem,
            OsvVulnerability.package_name == package_name,
        )
        .first()
    )
    assert item is not None  # noqa: S101  # matchedはrows一覧から取得したため必ず存在する（型の絞り込み）
    return build_osv_stix_vulnerability(item)


# コレクションレジストリ。KEVのcollection_idは変更禁止（既存クライアントの
# 購読設定が壊れるため）。OSVは固定値
COLLECTIONS: dict[str, CollectionSpec] = {
    "d4d8f0c0-3f5f-5b1e-9c1a-6f6f6a6b6a6a": CollectionSpec(
        collection_id="d4d8f0c0-3f5f-5b1e-9c1a-6f6f6a6b6a6a",
        title="CISA KEV Vulnerabilities",
        description="CISA KEV（悪用確認済み脆弱性）カタログのSTIX 2.1 Vulnerability SDO",
        model=Vulnerability,
        build=build_kev_stix_vulnerability,
        get_object=_get_kev_object,
    ),
    "84be1117-7e69-58ed-a0dc-d2f2bb7f60ca": CollectionSpec(
        collection_id="84be1117-7e69-58ed-a0dc-d2f2bb7f60ca",
        title="OSV Vulnerabilities",
        description="OSV（Open Source Vulnerabilities）のSTIX 2.1 Vulnerability SDO",
        model=OsvVulnerability,
        build=build_osv_stix_vulnerability,
        get_object=_get_osv_object,
    ),
}
