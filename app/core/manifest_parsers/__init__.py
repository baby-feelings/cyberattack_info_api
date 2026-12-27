"""依存ライブラリロックファイルのパーサー群（DEPSCAN・DEPSOPS が共有）。

言語・エコシステムごとのロックファイルをパースし、共通形式 `DependencyRef`
（ecosystem, name, version）のリストへ正規化する。
"""
import re
from collections.abc import Callable, Iterable

from app.core.manifest_parsers.base import DependencyRef, ManifestParseError
from app.core.manifest_parsers.cargo_lock import parse_cargo_lock
from app.core.manifest_parsers.composer_lock import parse_composer_lock
from app.core.manifest_parsers.gemfile_lock import parse_gemfile_lock
from app.core.manifest_parsers.go_sum import parse_go_sum
from app.core.manifest_parsers.mix_lock import parse_mix_lock
from app.core.manifest_parsers.package_lock_json import parse_package_lock_json
from app.core.manifest_parsers.packages_lock_json import parse_packages_lock_json
from app.core.manifest_parsers.pom_xml import parse_pom_xml
from app.core.manifest_parsers.pubspec_lock import parse_pubspec_lock
from app.core.manifest_parsers.requirements_txt import parse_requirements_txt

# ファイル名（basename） → パーサー関数
# NOTE: dict の走査順に依存するため、より具体的なファイル名を先に定義する
# （例: "packages.lock.json" は "package-lock.json" と別物）
PARSERS: dict[str, Callable[[str], list[DependencyRef]]] = {
    "requirements.txt": parse_requirements_txt,
    "package-lock.json": parse_package_lock_json,
    "packages.lock.json": parse_packages_lock_json,
    "pubspec.lock": parse_pubspec_lock,
    "go.sum": parse_go_sum,
    "pom.xml": parse_pom_xml,
    "Gemfile.lock": parse_gemfile_lock,
    "Cargo.lock": parse_cargo_lock,
    "composer.lock": parse_composer_lock,
    "mix.lock": parse_mix_lock,
}

# 検出対象のロックファイル名（Git Tree API のパス末尾との照合に使う）
LOCKFILE_FILENAMES = frozenset(PARSERS.keys())


# 名前を変えた requirements（requirements-dev.txt など）
_REQUIREMENTS_VARIANT_RE = re.compile(r"^requirements(?:[-_.][A-Za-z0-9_.\-]+)?\.txt$")
_REQUIREMENTS = "requirements.txt"


def manifest_kind(filename: str) -> str | None:
    """ファイル名（basename）が対応する形式の名前（`PARSERS` のキー）。対応していなければ None。"""
    if filename in PARSERS:
        return filename
    return _REQUIREMENTS if _REQUIREMENTS_VARIANT_RE.match(filename) else None


def find_manifests(paths: Iterable[str]) -> dict[str, str]:
    """ファイルの一覧から、読むロックファイルを選ぶ。

    `semgrep-cli.txt` のように名前が自由なものは、pip-compile の入力（同じ名前の `.in`）が
    隣にあれば requirements として読む。

    Returns:
        `{パス: 形式の名前}`（一覧の順）
    """
    all_paths = list(paths)
    existing = set(all_paths)
    found: dict[str, str] = {}
    for path in all_paths:
        kind = manifest_kind(path.rsplit("/", 1)[-1])
        if kind is None and path.endswith(".txt") and f"{path[:-4]}.in" in existing:
            kind = _REQUIREMENTS
        if kind is not None:
            found[path] = kind
    return found


def parse_manifest(filename: str, content: str) -> list[DependencyRef]:
    """ファイル名から対応するパーサーを選び、内容をパースする。

    Args:
        filename: ファイル名（basename。例: "requirements.txt"）
        content: ファイルの中身

    Returns:
        DependencyRef のリスト（未対応ファイルの場合は空リスト）

    Raises:
        ManifestParseError: ファイルが壊れていて解析できない
    """
    kind = manifest_kind(filename)
    if kind is None:
        return []
    # 先頭の BOM は、壊れているのではないので取り除く
    return PARSERS[kind](content.removeprefix("\ufeff"))


__all__ = [
    "DependencyRef", "ManifestParseError", "PARSERS", "LOCKFILE_FILENAMES",
    "find_manifests", "manifest_kind", "parse_manifest",
]
