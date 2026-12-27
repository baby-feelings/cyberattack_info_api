"""言語（Python・Node.js・Flutter・Dart）と、CI の設定（Java を含む）からの検出。"""
import re
from collections.abc import Callable

from app.runtimes.detector.base import (
    DetectedRuntime,
    lines_of,
    load_json_object,
    to_cycle,
)
from app.runtimes.enums import Runtime

# firebase.json の Python の runtime（`python313`）の数字の最小の桁数（メジャー1桁＋マイナー2桁）
_PYTHON_RUNTIME_MIN_DIGITS = 3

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


def _runtime_for_tool(name: str) -> Runtime:
    """`python` `node` `nodejs` といった表記を、識別子にそろえる。"""
    return Runtime.NODEJS if name == "node" else Runtime(name)


def detect_dockerfile(path: str, content: str) -> list[DetectedRuntime]:
    found = []
    for line in lines_of(content):
        match = _FROM_RE.match(line)
        if not match:
            continue
        runtime = _runtime_for_tool(match.group(1).lower())
        cycle = to_cycle(runtime, match.group(2))
        if cycle:
            found.append(DetectedRuntime(runtime, cycle, path, True))
    return found


def single_version_file(runtime: Runtime) -> Callable[[str, str], list[DetectedRuntime]]:
    """`.python-version` `.nvmrc` のような、先頭の1行にバージョンだけを書くファイルの検出関数。"""
    def detect(path: str, content: str) -> list[DetectedRuntime]:
        lines = lines_of(content)
        cycle = to_cycle(runtime, lines[0]) if lines else None
        return [DetectedRuntime(runtime, cycle, path, True)] if cycle else []
    return detect


def detect_tool_versions(path: str, content: str) -> list[DetectedRuntime]:
    found = []
    for line in lines_of(content):
        match = _TOOL_VERSIONS_RE.match(line)
        if not match:
            continue
        runtime = _runtime_for_tool(match.group(1))
        cycle = to_cycle(runtime, match.group(2))
        if cycle:
            found.append(DetectedRuntime(runtime, cycle, path, True))
    return found


def detect_workflow(path: str, content: str) -> list[DetectedRuntime]:
    found = []
    for line in lines_of(content):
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


def detect_firebase(path: str, content: str) -> list[DetectedRuntime]:
    """`firebase.json` の `functions[].runtime`（`python313` → 3.13、`nodejs24` → 24）。"""
    functions = load_json_object(content).get("functions")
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


def detect_package_json(path: str, content: str) -> list[DetectedRuntime]:
    """`package.json` の `engines.node`（下限の指定のため pinned=False）。"""
    engines = load_json_object(content).get("engines")
    node = engines.get("node") if isinstance(engines, dict) else None
    cycle = to_cycle(Runtime.NODEJS, node) if isinstance(node, str) else None
    return [DetectedRuntime(Runtime.NODEJS, cycle, path, False)] if cycle else []


def detect_pubspec(path: str, content: str) -> list[DetectedRuntime]:
    """`pubspec.yaml` の `environment.sdk`（Dart）・`environment.flutter`（下限の指定）。"""
    found = []
    for line in lines_of(content):
        match = _PUBSPEC_RE.match(line)
        if not match:
            continue
        runtime = Runtime.DART if match.group(1) == "sdk" else Runtime.FLUTTER
        cycle = to_cycle(runtime, match.group(2))
        if cycle:
            found.append(DetectedRuntime(runtime, cycle, path, False))
    return found


def detect_pyproject(path: str, content: str) -> list[DetectedRuntime]:
    for line in lines_of(content):
        match = _REQUIRES_PYTHON_RE.match(line)
        if match:
            cycle = to_cycle(Runtime.PYTHON, match.group(1))
            return [DetectedRuntime(Runtime.PYTHON, cycle, path, False)] if cycle else []
    return []


def detect_fvmrc(path: str, content: str) -> list[DetectedRuntime]:
    """`.fvmrc`（FVM）の `{"flutter": "3.47.6"}`。"""
    value = load_json_object(content).get("flutter")
    cycle = to_cycle(Runtime.FLUTTER, value) if isinstance(value, str) else None
    return [DetectedRuntime(Runtime.FLUTTER, cycle, path, True)] if cycle else []
