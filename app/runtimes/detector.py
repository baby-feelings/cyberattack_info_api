"""設定ファイルから、使っている言語・実行環境のバージョンを検出する（RUNTIME）。

GitHub への接続は呼び出し側（`crawler`）が担い、ここは「ファイルのパスと内容 → 検出結果」の
純粋な変換だけを持つ（副作用がなく、テストしやすい）。

検出する場所（`pinned` は、版を固定しているか）:

| ファイル | 検出するもの | pinned |
|---|---|---|
| `Dockerfile` の `FROM python:3.13` / `node:24` | Python・Node.js | True |
| `.python-version` / `.nvmrc` / `.node-version` / `.tool-versions` / `.fvmrc` | 各言語 | True |
| `.github/workflows/*.yml` の `python-version` `node-version` `flutter-version` | 各言語 | True |
| `firebase.json` の `"runtime": "python313"` / `"nodejs24"` | Python・Node.js | True |
| `package.json` の `engines.node` | Node.js | False（下限の指定） |
| `pubspec.yaml` の `environment.sdk` / `flutter` | Dart・Flutter | False（下限の指定） |
| `pyproject.toml` の `requires-python` | Python | False（下限の指定） |
| `build.gradle(.kts)` の数字の `targetSdk` | Android targetSdk | True |
| `build.gradle(.kts)` `settings.gradle(.kts)` のプラグインの版 | AGP・Kotlin | True |
| `gradle-wrapper.properties` の `distributionUrl` | Gradle | True |
| `.github/workflows/*.yml` の `java-version` | Java | True |

外部のリポジトリのファイルを読むため、正規表現は入れ子の量指定子を避け、入力は1行ずつ、
長さを切って処理する（ReDoS 対策）。
"""
import json
import re
from collections.abc import Callable
from dataclasses import dataclass

from app.core.github.tree_paths import is_dockerfile
from app.runtimes.enums import MAJOR_ONLY_RUNTIMES, Runtime

# 1行・1ファイルあたりで見る長さの上限（異常に大きいファイルへの安全弁）
_MAX_LINE_LENGTH = 500
_MAX_FILE_LINES = 5000

# firebase.json の Python の runtime（`python313`）の数字の最小の桁数（メジャー1桁＋マイナー2桁）
_PYTHON_RUNTIME_MIN_DIGITS = 3

# バージョン文字列（先頭の演算子・v を除いた、`3.13` `3.13.5` `24` `24.x` など）
_VERSION_RE = re.compile(r"v?(\d{1,4})(?:\.(\d{1,4}|x|\*))?")
# 比較演算子（`>=3.13` `^3.13.0` `~22` など。先頭から取り除く）
_OPERATOR_CHARS = "<>=^~ \t\"'"

# Dockerfile の `FROM python:3.13-slim`（`--platform=...` を挟んでもよい）
_FROM_RE = re.compile(
    r"^\s*FROM\s+(?:--\S{1,60}\s+)?(?:[\w.\-]{1,60}/){0,3}(python|node):(\S{1,60})",
    re.IGNORECASE,
)
# GitHub Actions の `python-version: "3.13"` / `node-version: [20, 22]`
_ACTIONS_RE = re.compile(
    r"^\s*-?\s*(python|node|flutter|java)-version\s*:\s*(.{1,200})$",
)
# firebase.json の `"runtime": "python313"` / `"nodejs24"`
_FIREBASE_RUNTIME_RE = re.compile(r"^(python|nodejs)(\d{2,4})$")
# .tool-versions の `python 3.13.5`
_TOOL_VERSIONS_RE = re.compile(r"^\s*(python|nodejs|node|flutter|dart)\s+(\S{1,40})")
# pyproject.toml の `requires-python = ">=3.13"`
_REQUIRES_PYTHON_RE = re.compile(r"^\s*requires-python\s*=\s*[\"']([^\"']{1,60})[\"']")
# pubspec.yaml の `sdk: ^3.13.0` / `flutter: ">=3.47.0"`
_PUBSPEC_RE = re.compile(r"^\s{1,8}(sdk|flutter)\s*:\s*[\"']?([^\"'\s#]{1,60})")


# build.gradle の `targetSdk = 36` / `targetSdkVersion 36`（`flutter.targetSdkVersion` は読まない）
_TARGET_SDK_RE = re.compile(r"^\s*targetSdk(?:Version)?(?:\s*=\s*|\s+)(\d{1,3})\s*(?://.*)?$")
# `id("com.android.application") version "8.7.3"`
_GRADLE_PLUGIN_RE = re.compile(
    r"^\s*id\s*\(?\s*[\"'](com\.android\.application|org\.jetbrains\.kotlin\.android)[\"']"
    r"\s*\)?\s*version\s*[\"']([^\"']{1,40})[\"']"
)
_GRADLE_PLUGINS = {
    "com.android.application": Runtime.AGP,
    "org.jetbrains.kotlin.android": Runtime.KOTLIN,
}
# gradle-wrapper.properties の `distributionUrl=.../gradle-8.12-all.zip`
_GRADLE_WRAPPER_RE = re.compile(
    r"^\s*distributionUrl\s*=.{0,200}gradle-(\d{1,3}\.\d{1,3}(?:\.\d{1,3})?)-(?:all|bin)\.zip"
)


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


def _runtime_for_tool(name: str) -> Runtime:
    """`python` `node` `nodejs` といった表記を、識別子にそろえる。"""
    return Runtime.NODEJS if name == "node" else Runtime(name)


def _lines(content: str) -> list[str]:
    """内容を行に分ける（長い行・多すぎる行は切り捨てる）。"""
    return [line[:_MAX_LINE_LENGTH] for line in content.splitlines()[:_MAX_FILE_LINES]]


def _detect_dockerfile(path: str, content: str) -> list[DetectedRuntime]:
    found = []
    for line in _lines(content):
        match = _FROM_RE.match(line)
        if not match:
            continue
        runtime = _runtime_for_tool(match.group(1).lower())
        cycle = to_cycle(runtime, match.group(2))
        if cycle:
            found.append(DetectedRuntime(runtime, cycle, path, True))
    return found


def _detect_single_version_file(
    runtime: Runtime, path: str, content: str,
) -> list[DetectedRuntime]:
    """`.python-version` `.nvmrc` のような、先頭の1行にバージョンだけを書くファイル。"""
    lines = _lines(content)
    cycle = to_cycle(runtime, lines[0]) if lines else None
    return [DetectedRuntime(runtime, cycle, path, True)] if cycle else []


def _detect_tool_versions(path: str, content: str) -> list[DetectedRuntime]:
    found = []
    for line in _lines(content):
        match = _TOOL_VERSIONS_RE.match(line)
        if not match:
            continue
        runtime = _runtime_for_tool(match.group(1))
        cycle = to_cycle(runtime, match.group(2))
        if cycle:
            found.append(DetectedRuntime(runtime, cycle, path, True))
    return found


def _detect_workflow(path: str, content: str) -> list[DetectedRuntime]:
    found = []
    for line in _lines(content):
        match = _ACTIONS_RE.match(line)
        if not match:
            continue
        runtime = _runtime_for_tool(match.group(1))
        # `["3.12", "3.13"]` のような一覧は、要素ごとに読む（`${{ matrix.x }}` は読み取れない）
        value = match.group(2).split("#", 1)[0].strip().strip("[]")
        for item in value.split(","):
            cycle = to_cycle(runtime, item.strip().strip("\"'"))
            if cycle:
                found.append(DetectedRuntime(runtime, cycle, path, True))
    return found


def _detect_firebase(path: str, content: str) -> list[DetectedRuntime]:
    """`firebase.json` の `functions[].runtime`（`python313` → 3.13、`nodejs24` → 24）。"""
    try:
        data = json.loads(content)
    except ValueError:
        return []
    functions = data.get("functions") if isinstance(data, dict) else None
    entries = functions if isinstance(functions, list) else [functions]
    found = []
    for entry in entries:
        runtime_text = entry.get("runtime") if isinstance(entry, dict) else None
        match = _FIREBASE_RUNTIME_RE.match(runtime_text) if isinstance(runtime_text, str) else None
        if not match:
            continue
        runtime, digits = match.group(1), match.group(2)
        if runtime == Runtime.NODEJS:
            found.append(DetectedRuntime(Runtime.NODEJS, str(int(digits)), path, True))
        elif len(digits) >= _PYTHON_RUNTIME_MIN_DIGITS:
            # python313 → 3.13（先頭1桁がメジャー、残りがマイナー）
            cycle = f"{digits[0]}.{int(digits[1:])}"
            found.append(DetectedRuntime(Runtime.PYTHON, cycle, path, True))
    return found


def _detect_package_json(path: str, content: str) -> list[DetectedRuntime]:
    """`package.json` の `engines.node`（下限の指定のため pinned=False）。"""
    try:
        data = json.loads(content)
    except ValueError:
        return []
    engines = data.get("engines") if isinstance(data, dict) else None
    node = engines.get("node") if isinstance(engines, dict) else None
    cycle = to_cycle(Runtime.NODEJS, node) if isinstance(node, str) else None
    return [DetectedRuntime(Runtime.NODEJS, cycle, path, False)] if cycle else []


def _detect_pubspec(path: str, content: str) -> list[DetectedRuntime]:
    """`pubspec.yaml` の `environment.sdk`（Dart）・`environment.flutter`（下限の指定）。"""
    found = []
    for line in _lines(content):
        match = _PUBSPEC_RE.match(line)
        if not match:
            continue
        runtime = Runtime.DART if match.group(1) == "sdk" else Runtime.FLUTTER
        cycle = to_cycle(runtime, match.group(2))
        if cycle:
            found.append(DetectedRuntime(runtime, cycle, path, False))
    return found


def _detect_pyproject(path: str, content: str) -> list[DetectedRuntime]:
    for line in _lines(content):
        match = _REQUIRES_PYTHON_RE.match(line)
        if match:
            cycle = to_cycle(Runtime.PYTHON, match.group(1))
            return [DetectedRuntime(Runtime.PYTHON, cycle, path, False)] if cycle else []
    return []


def _detect_fvmrc(path: str, content: str) -> list[DetectedRuntime]:
    """`.fvmrc`（FVM）の `{"flutter": "3.47.6"}`。"""
    try:
        data = json.loads(content)
    except ValueError:
        return []
    value = data.get("flutter") if isinstance(data, dict) else None
    cycle = to_cycle(Runtime.FLUTTER, value) if isinstance(value, str) else None
    return [DetectedRuntime(Runtime.FLUTTER, cycle, path, True)] if cycle else []


def _detect_gradle_build(path: str, content: str) -> list[DetectedRuntime]:
    """`build.gradle(.kts)`・`settings.gradle(.kts)` の targetSdk と、AGP・Kotlin の版。"""
    found = []
    for line in _lines(content):
        target = _TARGET_SDK_RE.match(line)
        if target:
            found.append(DetectedRuntime(Runtime.ANDROID_TARGET_SDK, target.group(1), path, True))
        plugin = _GRADLE_PLUGIN_RE.match(line)
        if plugin:
            runtime = _GRADLE_PLUGINS[plugin.group(1)]
            cycle = to_cycle(runtime, plugin.group(2))
            if cycle:
                found.append(DetectedRuntime(runtime, cycle, path, True))
    return found


def _detect_gradle_wrapper(path: str, content: str) -> list[DetectedRuntime]:
    for line in _lines(content):
        match = _GRADLE_WRAPPER_RE.match(line)
        cycle = to_cycle(Runtime.GRADLE, match.group(1)) if match else None
        if cycle:
            return [DetectedRuntime(Runtime.GRADLE, cycle, path, True)]
    return []


# ファイル名（末尾）→ 検出関数
_BY_BASENAME = {
    ".python-version": lambda p, c: _detect_single_version_file(Runtime.PYTHON, p, c),
    ".nvmrc": lambda p, c: _detect_single_version_file(Runtime.NODEJS, p, c),
    ".node-version": lambda p, c: _detect_single_version_file(Runtime.NODEJS, p, c),
    ".tool-versions": _detect_tool_versions,
    ".fvmrc": _detect_fvmrc,
    "firebase.json": _detect_firebase,
    "package.json": _detect_package_json,
    "pubspec.yaml": _detect_pubspec,
    "pyproject.toml": _detect_pyproject,
    "build.gradle": _detect_gradle_build,
    "build.gradle.kts": _detect_gradle_build,
    "settings.gradle": _detect_gradle_build,
    "settings.gradle.kts": _detect_gradle_build,
    "gradle-wrapper.properties": _detect_gradle_wrapper,
}


def _is_workflow(path: str) -> bool:
    """GitHub Actions のワークフローファイル。"""
    return path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml"))


def _detector_for(path: str) -> Callable[[str, str], list[DetectedRuntime]] | None:
    """パスに合う検出関数（ファイル名 → Dockerfile → ワークフローの順）。対象外なら None。"""
    basename = path.rsplit("/", 1)[-1]
    if basename in _BY_BASENAME:
        return _BY_BASENAME[basename]
    if is_dockerfile(path):
        return _detect_dockerfile
    if _is_workflow(path):
        return _detect_workflow
    return None


def is_candidate(path: str) -> bool:
    """検出の対象になりうるファイルのパスか（取得するファイルを絞るための判定）。"""
    return _detector_for(path) is not None


def detect_runtimes(path: str, content: str) -> list[DetectedRuntime]:
    """ファイルのパスと内容から、使っている言語・実行環境を検出する（重複は除く）。"""
    detector = _detector_for(path)
    found = detector(path, content) if detector is not None else []
    # 同じファイルに同じ版が複数回出ても、1件にまとめる（出現順は保つ）
    return list(dict.fromkeys(found))
