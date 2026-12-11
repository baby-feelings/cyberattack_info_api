"""MCP ツール定義（名前・説明文・入力スキーマ）の台帳テスト（Issue #669）。

ツールポイズニング（説明文に悪意ある指示を埋め込む攻撃）への備えとして、公開している全ツールの
定義をスナップショット（`tool_definitions.snapshot.json`）に固定する。定義が変わる（SDK の更新・
ツールの追加や変更）と、このテストが落ちる。意図した変更のときは、台帳を更新して、差分を PR で
レビューする:

    UPDATE_TOOL_DEFINITIONS=1 pytest tests/mcp_server/test_tool_definitions.py
"""
import asyncio
import json
import os
from pathlib import Path
from typing import Any

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("GITHUB_USERNAME", "test-github-user")
os.environ.setdefault("SESSION_SECRET_KEY", "test-session-secret-key-for-pytest")

from app.mcp_server.server import McpServer  # noqa: E402

_SNAPSHOT = Path(__file__).with_name("tool_definitions.snapshot.json")
_UPDATE_HINT = (
    "MCP ツール定義が台帳と違う。意図した変更なら、"
    "`UPDATE_TOOL_DEFINITIONS=1 pytest tests/mcp_server/test_tool_definitions.py` で台帳を更新し、"
    "差分（特に description）をレビューすること。"
)


def _current_definitions() -> dict[str, dict[str, Any]]:
    """いま公開されている全ツールの定義（名前をキーにした辞書）。"""
    mcp, _ = McpServer._build()
    tools = asyncio.run(mcp.list_tools())
    return {
        t.name: t.model_dump(mode="json", by_alias=True, exclude_none=True) for t in tools
    }


def _load_snapshot() -> dict[str, dict[str, Any]]:
    """コミット済みの台帳（無ければ空。更新モードの環境変数があれば、現在の定義で作り直す）。"""
    if os.environ.get("UPDATE_TOOL_DEFINITIONS"):
        _SNAPSHOT.write_text(
            json.dumps(_current_definitions(), ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return json.loads(_SNAPSHOT.read_text(encoding="utf-8"))


def test_exposed_tool_names_match_the_allowlist():
    """想定外のツールが公開されていない（許可リストと一致する）こと。"""
    assert sorted(_current_definitions()) == sorted(_load_snapshot()), _UPDATE_HINT


def test_every_tool_definition_matches_the_snapshot():
    """全ツールの定義（説明文・入力スキーマなど）が台帳から変わっていないこと。"""
    assert _current_definitions() == _load_snapshot(), _UPDATE_HINT


def test_every_tool_has_a_description():
    """説明文の無いツールが無いこと（台帳に空の説明文を固定してしまわないため）。"""
    empty = [name for name, d in _current_definitions().items() if not d.get("description")]
    assert empty == []
