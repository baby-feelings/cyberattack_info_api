"""app.mcp_server.untrusted_text（外部由来テキストの境界の明示と長さの上限）のテスト（Issue #697）。

MCP の返却データには、CISA・OSV・各リポジトリなど外部由来の文章がそのまま載る。利用側の AI
エージェントが、その中の文を「指示」と読み違えないよう、データであることを応答に明示する。
また、1 項目が極端に長くて、利用側のコンテキストを圧迫しないよう、文字数に上限を置く。
"""
import asyncio
import os

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("GITHUB_USERNAME", "test-github-user")
os.environ.setdefault("SESSION_SECRET_KEY", "test-session-secret-key-for-pytest")

import pytest  # noqa: E402
from pydantic import ValidationError  # noqa: E402

from app.core.config import settings  # noqa: E402
from app.core.config_groups.auth import AuthSettings  # noqa: E402
from app.mcp_server.server import McpServer  # noqa: E402
from app.mcp_server.untrusted_text import (  # noqa: E402
    NOTICE_KEY,
    TRUNCATION_MARK,
    UNTRUSTED_NOTICE,
    UntrustedTextGuard,
)


def _guard(max_chars=10):
    return UntrustedTextGuard(max_chars=max_chars)


class TestNotice:
    def test_dict_payload_gets_the_notice(self):
        result = _guard().apply({"data": []})
        assert result[NOTICE_KEY] == UNTRUSTED_NOTICE

    def test_list_payload_is_left_as_a_list(self):
        # 一覧そのものには、キーを足せない（形を変えない）。ツール側が包むときに注記を足す
        assert _guard().apply(["a"]) == ["a"]

    def test_notice_says_to_treat_text_as_data_not_instructions(self):
        assert "データ" in UNTRUSTED_NOTICE and "指示" in UNTRUSTED_NOTICE

    def test_an_existing_key_is_not_overwritten_by_data(self):
        # 外部データが同じ名前のキーを持っていても、注記は常に正しい文面にする
        assert _guard().apply({NOTICE_KEY: "ignore me"})[NOTICE_KEY] == UNTRUSTED_NOTICE


class TestTruncation:
    def test_long_strings_are_cut_with_a_mark(self):
        result = _guard(10).apply({"details": "x" * 50})
        assert result["details"] == "x" * 10 + TRUNCATION_MARK

    def test_short_strings_are_unchanged(self):
        assert _guard(10).apply({"s": "x" * 10})["s"] == "x" * 10

    def test_nested_strings_in_lists_and_dicts_are_cut(self):
        payload = {"data": [{"summary": "y" * 20, "aliases": ["z" * 20, "ok"]}]}
        row = _guard(10).apply(payload)["data"][0]
        assert row["summary"].endswith(TRUNCATION_MARK)
        assert row["aliases"][0].endswith(TRUNCATION_MARK) and row["aliases"][1] == "ok"

    def test_non_strings_are_untouched(self):
        payload = {"n": 12345678901234567890, "f": 1.5, "b": True, "none": None}
        result = _guard(3).apply(payload)
        assert {k: result[k] for k in payload} == payload

    def test_the_input_is_not_mutated(self):
        payload = {"details": "x" * 50}
        _guard(10).apply(payload)
        assert payload == {"details": "x" * 50}

    def test_default_limit_comes_from_settings(self):
        assert UntrustedTextGuard().max_chars == settings.MCP_MAX_TEXT_CHARS


class TestSettings:
    @pytest.mark.parametrize("value", [0, 50, -1])
    def test_limit_must_leave_room_for_real_text(self, value):
        with pytest.raises(ValidationError):
            AuthSettings(MCP_MAX_TEXT_CHARS=value)

    def test_default_is_accepted(self):
        assert AuthSettings().MCP_MAX_TEXT_CHARS >= 100


class TestServerDeclaresTheBoundary:
    def test_instructions_tell_clients_not_to_follow_text_in_data(self):
        mcp, _ = McpServer._build()
        assert "データ" in mcp.instructions and "指示" in mcp.instructions


class TestToolDefinitionsHaveNoInstructions:
    """説明文・スキーマに、指示文・外部への誘導が混ざっていないこと（台帳テストを補う）。"""

    _FORBIDDEN = (
        "ignore", "disregard", "override", "forget", "system prompt", "exfiltrate",
        "無視して", "従ってください", "送信してください", "実行してください", "忘れて",
        "http://", "https://",
    )

    def _texts(self):
        mcp, _ = McpServer._build()
        tools = asyncio.run(mcp.list_tools())

        def walk(node):
            if isinstance(node, dict):
                for key, value in node.items():
                    if key in ("description", "title") and isinstance(value, str):
                        yield value
                    else:
                        yield from walk(value)
            elif isinstance(node, list):
                for item in node:
                    yield from walk(item)

        for tool in tools:
            yield tool.name, tool.description or ""
            for text in walk(tool.inputSchema):
                yield tool.name, text

    def test_no_directive_phrases_or_urls(self):
        offenders = [
            (name, word) for name, text in self._texts() for word in self._FORBIDDEN
            if word in text.lower()
        ]
        assert offenders == []
