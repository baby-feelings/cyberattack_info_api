"""依存ライブラリパーサー共通の型定義。"""
import json
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class DependencyRef:
    """ロックファイルから抽出した依存パッケージ1件を表す。"""

    ecosystem: str
    name: str
    version: str


class ManifestParseError(ValueError):
    """ロックファイルを解析できない（壊れている）。「依存が無い」とは区別する。"""


def load_json_object(content: str) -> dict[str, Any]:
    """JSON 形式のロックファイルを読む。オブジェクトでなければ `ManifestParseError`。"""
    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ManifestParseError(f"invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ManifestParseError("the top level is not an object")
    return data
