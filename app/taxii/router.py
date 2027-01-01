"""KEV/OSVデータのTAXII 2.1配信（Issue #134、OSV拡張）。

複数の脆弱性DB・APIを跨いで情報を収集する際、標準フォーマットの欠如が
相互運用の障害となっている問題に対応する。MISP等の既存CTI共有基盤や
SIEM/TIPからの購読を想定した、最小構成のTAXII 2.1サーバー実装
（discovery・api-root・collections・objects）を提供する。

当初はKEV専用（app.kev.taxii）として実装したが、TAXIIはKEV固有ではなく
複数ドメインを跨ぐ配信機構であるため app.taxii.router へ移動し、コレクション
レジストリパターンでKEV/OSVの2ドメインに対応する。

対応範囲: 配信（読み取り専用）のみ。以下はスコープ外
（Issue #134本文もTAXIIを「将来的な拡張」と位置づけているため、
まずは購読可能な最小構成を提供する）:
- STIXオブジェクトのPUSH（書き込み）
- manifestエンドポイント（TAXII 2.1では任意〈MAY〉のため省略）
- TAXII固有の認証方式（OAuth2等）。既存API共通の
  X-API-KEY/Authorization: Bearer（require_public_api_key）で保護する
- フルのTAXIIページネーション（Content-Range・X-TAXII-Date-Added-* ヘッダー）。
  added_after・limit のみの簡易フィルタとする

**KEV向けの既存コレクションID・単一API root構成・エンドポイントパス・
レスポンス形式は一切変更していない**（既存クライアントの購読設定を壊さない
ための後方互換性維持）。
"""
import json
import logging
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response, Security
from sqlalchemy.orm import Session

from app.auth.api_key import require_public_api_key
from app.core.database import get_db
from app.taxii.collections import COLLECTIONS, CollectionSpec

logger = logging.getLogger(__name__)

_TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"
_STIX_MEDIA_TYPE = "application/stix+json;version=2.1"

# 単一API root構成（KEV/OSVをまとめて同じapi-root配下のコレクションとして
# 配信する）。api-root名はKEV専用実装当時から変更しない
_API_ROOT = "cyberattack-info-api"


taxii_router = APIRouter(
    prefix="/taxii2",
    tags=["taxii"],
    dependencies=[Security(require_public_api_key)],
)


def _taxii_response(payload: dict[str, Any]) -> Response:
    return Response(content=json.dumps(payload), media_type=_TAXII_MEDIA_TYPE)


def _get_collection_or_404(collection_id: str) -> CollectionSpec:
    spec = COLLECTIONS.get(collection_id)
    if spec is None:
        raise HTTPException(status_code=404, detail="collection not found")
    return spec


def _validate_root(api_root: str) -> None:
    if api_root != _API_ROOT:
        raise HTTPException(status_code=404, detail="api-root not found")


def _validate_root_and_collection(api_root: str, collection_id: str) -> CollectionSpec:
    _validate_root(api_root)
    return _get_collection_or_404(collection_id)


def _collection_resource(spec: CollectionSpec) -> dict[str, Any]:
    return {
        "id": spec.collection_id,
        "title": spec.title,
        "description": spec.description,
        "can_read": True,
        "can_write": False,
        "media_types": [_STIX_MEDIA_TYPE],
    }


@taxii_router.get("/", summary="TAXII 2.1 Discovery")
def discovery() -> Response:
    """TAXIIサーバーのDiscoveryエンドポイント。利用可能なAPI rootを返す。"""
    return _taxii_response({
        "title": "サイバー攻撃情報API TAXII 2.1 サーバー",
        "description": (
            "CISA KEV（悪用確認済み脆弱性）・OSV（Open Source Vulnerabilities）を"
            "STIX 2.1形式で配信する。"
        ),
        "default": f"/taxii2/{_API_ROOT}/",
        "api_roots": [f"/taxii2/{_API_ROOT}/"],
    })


@taxii_router.get("/{api_root}/", summary="TAXII 2.1 API Root")
def api_root_info(api_root: str) -> Response:
    """API rootの情報（対応バージョン・最大コンテンツ長）を返す。"""
    _validate_root(api_root)
    return _taxii_response({
        "title": "サイバー攻撃情報API",
        "description": "CISA KEV・OSVデータのTAXII 2.1配信",
        "versions": [_TAXII_MEDIA_TYPE],
        "max_content_length": 10_485_760,
    })


@taxii_router.get("/{api_root}/collections/", summary="TAXII 2.1 Collections")
def list_collections(api_root: str) -> Response:
    """このAPI root配下のコレクション一覧を返す（KEV/OSVの2件）。"""
    _validate_root(api_root)
    return _taxii_response({
        "collections": [_collection_resource(spec) for spec in COLLECTIONS.values()],
    })


@taxii_router.get(
    "/{api_root}/collections/{collection_id}/", summary="TAXII 2.1 Collection",
)
def get_collection(api_root: str, collection_id: str) -> Response:
    """指定コレクションの情報を返す。"""
    spec = _validate_root_and_collection(api_root, collection_id)
    return _taxii_response(_collection_resource(spec))


@taxii_router.get(
    "/{api_root}/collections/{collection_id}/objects/", summary="TAXII 2.1 Objects",
)
def list_objects(
    api_root: str,
    collection_id: str,
    db: Annotated[Session, Depends(get_db)],
    added_after: datetime | None = Query(
        None, description="この日時以降に更新されたオブジェクトのみ返す（差分取得用）",
    ),
    limit: int = Query(100, ge=1, le=1000, description="最大取得件数"),
) -> Response:
    """コレクション内のSTIXオブジェクトを取得する。"""
    spec = _validate_root_and_collection(api_root, collection_id)

    objects = spec.query_objects(db, added_after, limit)

    logger.info(
        "taxii list_objects: collection=%s, added_after=%r, count=%d",
        collection_id, added_after, len(objects),
    )
    return _taxii_response({"objects": objects})


@taxii_router.get(
    "/{api_root}/collections/{collection_id}/objects/{object_id}/",
    summary="TAXII 2.1 Object（単体取得）",
)
def get_object(
    api_root: str, collection_id: str, object_id: str, db: Annotated[Session, Depends(get_db)],
) -> Response:
    """STIXオブジェクトIDを指定して1件取得する。

    STIXオブジェクトIDは各ドメインの自然キーのuuid5ハッシュ（決定論的だが
    一方向）のため、逆引きには自然キー一覧との照合が必要。各コレクションの
    規模（数千件程度）では線形走査でも実用上問題ない。
    """
    spec = _validate_root_and_collection(api_root, collection_id)

    stix_obj = spec.get_object(db, object_id)
    if stix_obj is None:
        raise HTTPException(status_code=404, detail="object not found")

    return _taxii_response({"objects": [stix_obj]})
