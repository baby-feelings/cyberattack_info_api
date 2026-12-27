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

分け方: 共通部分は `base`、言語と CI の設定は `languages`、Android のビルド環境は `android`。
ここは、ファイルのパスから検出関数を選ぶだけ。
"""
from collections.abc import Callable

from app.core.github.tree_paths import is_dockerfile
from app.runtimes.detector.android import detect_gradle_build, detect_gradle_wrapper
from app.runtimes.detector.base import DetectedRuntime, to_cycle
from app.runtimes.detector.languages import (
    detect_dockerfile,
    detect_firebase,
    detect_fvmrc,
    detect_package_json,
    detect_pubspec,
    detect_pyproject,
    detect_tool_versions,
    detect_workflow,
    single_version_file,
)
from app.runtimes.enums import Runtime

__all__ = ["DetectedRuntime", "detect_runtimes", "is_candidate", "to_cycle"]

# ファイル名（末尾）→ 検出関数
_BY_BASENAME = {
    ".python-version": single_version_file(Runtime.PYTHON),
    ".nvmrc": single_version_file(Runtime.NODEJS),
    ".node-version": single_version_file(Runtime.NODEJS),
    ".tool-versions": detect_tool_versions,
    ".fvmrc": detect_fvmrc,
    "firebase.json": detect_firebase,
    "package.json": detect_package_json,
    "pubspec.yaml": detect_pubspec,
    "pyproject.toml": detect_pyproject,
    "build.gradle": detect_gradle_build,
    "build.gradle.kts": detect_gradle_build,
    "settings.gradle": detect_gradle_build,
    "settings.gradle.kts": detect_gradle_build,
    "gradle-wrapper.properties": detect_gradle_wrapper,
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
        return detect_dockerfile
    if _is_workflow(path):
        return detect_workflow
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
