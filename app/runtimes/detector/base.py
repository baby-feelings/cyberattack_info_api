"""検出の共通部分（結果の型・版の文字列の読み取り・内容の読み込み）。

外部のリポジトリのファイルを読むため、入力は1行ずつ、長さを切って処理する（ReDoS 対策）。
"""
import json
import re
from dataclasses import dataclass

from app.runtimes.enums import MAJOR_ONLY_RUNTIMES, Runtime

# 1行・1ファイルあたりで見る長さの上限（異常に大きいファイルへの安全弁）
_MAX_LINE_LENGTH = 500
_MAX_FILE_LINES = 5000

# バージョン文字列（先頭の演算子・v を除いた、`3.13` `3.13.5` `24` `24.x` など）
_VERSION_RE = re.compile(r"v?(\d{1,4})(?:\.(\d{1,4}|x|\*))?")
# 比較演算子（`>=3.13` `^3.13.0` `~22` など。先頭から取り除く）
_OPERATOR_CHARS = "<>=^~ \t\"'"


@dataclass(frozen=True)
class DetectedRuntime:
    """設定ファイルから検出した、使っている言語・実行環境のバージョン1件。"""

    runtime: Runtime
    cycle: str
    source_path: str
    pinned: bool


def to_cycle(runtime: str, raw: str) -> str | None:
    """バージョン文字列を、系列（`3.13` / `24`）にそろえる。読み取れなければ None。

    - Node.js・Gradle・Java・targetSdk・PostgreSQL はメジャーのみ（`24` `v24.1.0` `24.x` → `24`）
    - Python・Flutter・Dart はメジャー.マイナー（`3.13` `3.13.5` `3.13-slim` → `3.13`）。
      マイナーが分からないもの（`3` `3.x`）は、どの系列か決められないため None
    - 比較演算子付きの下限（`>=3.13` `^3.5.0`）は、その下限を使う
    """
    text = raw.strip().lstrip(_OPERATOR_CHARS)[:_MAX_LINE_LENGTH]
    match = _VERSION_RE.match(text)
    if not match:
        return None
    major, minor = match.group(1), match.group(2)
    if runtime in MAJOR_ONLY_RUNTIMES:
        return major
    if minor is None or not minor.isdigit():
        return None
    return f"{int(major)}.{int(minor)}"


def lines_of(content: str) -> list[str]:
    """内容を行に分ける（長い行・多すぎる行は切り捨てる）。"""
    return [line[:_MAX_LINE_LENGTH] for line in content.splitlines()[:_MAX_FILE_LINES]]


def load_json_object(content: str) -> dict:
    """JSON のオブジェクトを読む。壊れている・オブジェクトでないときは、空の dict。"""
    try:
        data = json.loads(content)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}
