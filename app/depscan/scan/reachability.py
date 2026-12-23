"""DEPSCAN の到達可能性（reachability）ヒューリスティック判定。

「脆弱な依存が存在すること」と「その脆弱性が当該アプリで実際に到達・悪用可能で
あること」は別問題である（文献: 依存スキャナの偽陽性率97.5%、主因は到達不能
コードの検知）。本モジュールは、その第一段階として **import レベル**（＝脆弱な
パッケージがソースコード内で import/require/use されているか）のヒューリスティック
判定を行う。

**スコープと限界（意図的な設計判断）:**
- あくまで「パッケージがimportされているか」の判定であり、「脆弱な関数・APIが
  実際に呼び出されているか」（関数呼び出しレベルの解析）までは行わない。
  関数レベルの解析は (1) JS/TS・Dart・Ruby 等の正確な構文解析には専用パーサーが
  必要、(2) OSV の脆弱性データの大半には「どの関数が脆弱か」の構造化情報が
  無く判定基盤が無い、という2つの理由で本バージョンのスコープ外とする。
- パッケージ名からimport/require文中の識別子への変換は、エコシステムによって
  精度が大きく異なる。npm・Pub は変換規則がほぼ厳密（パッケージ名がそのまま
  import文字列になる）。PyPI・RubyGems・crates.io は一定のヒューリスティック
  正規化（ハイフン→アンダースコア等）で概ね対応できる。Maven・Packagist・Hex は
  パッケージ座標とソース内識別子（Javaパッケージ名・PHP名前空間・Elixirモジュール名）
  の対応関係が慣習的なものでしかなく、精度は最も低い（best-effort）。
"""
import re
from collections.abc import Callable
from dataclasses import dataclass

from app.core.ecosystem import Ecosystem
from app.depscan.enums import Reachability

# PyPI: パッケージ名とimport名が大きく異なる著名なケースのみ個別対応する
# （汎用的な解決は不可能なため、既知の主要パッケージに限定した補助的な措置）
_PYPI_IMPORT_OVERRIDES: dict[str, list[str]] = {
    "pyyaml": ["yaml"],
    "beautifulsoup4": ["bs4"],
    "pillow": ["pil"],
    "python-dateutil": ["dateutil"],
    "protobuf": ["google.protobuf"],
    "scikit-learn": ["sklearn"],
    "opencv-python": ["cv2"],
    "opencv-python-headless": ["cv2"],
    "python-dotenv": ["dotenv"],
    "python-jose": ["jose"],
    "pyjwt": ["jwt"],
    "msgpack-python": ["msgpack"],
}

def _pypi_candidates(package_name: str) -> list[str]:
    key = package_name.lower()
    if key in _PYPI_IMPORT_OVERRIDES:
        return _PYPI_IMPORT_OVERRIDES[key]
    return [re.sub(r"[-_.]+", "_", key)]


def _rubygems_candidates(package_name: str) -> list[str]:
    return [package_name, package_name.replace("-", "_")]


def _crates_candidates(package_name: str) -> list[str]:
    return [package_name.replace("-", "_")]


def _packagist_candidates(package_name: str) -> list[str]:
    # "vendor/package" 形式。名前空間との対応は慣習的なものでしかないため、
    # ハイフンを除いたパッケージ名部分のみを緩く照合する（best-effort）
    segment = package_name.rsplit("/", 1)[-1]
    return [segment.replace("-", "")]


def _hex_candidates(package_name: str) -> list[str]:
    # Elixir のモジュール名慣習（snake_case → PascalCase）に変換する（best-effort）
    pascal = "".join(part.capitalize() for part in package_name.split("_"))
    return [pascal, package_name]


def _maven_candidates(package_name: str) -> list[str]:
    # "groupId:artifactId" 形式。groupId をJavaパッケージ名プレフィックスとして扱う
    group_id = package_name.split(":", 1)[0]
    return [group_id]


def _pypi_pattern(escaped: str) -> re.Pattern[str]:
    return re.compile(
        r"^\s*(?:from\s+" + escaped + r"(?:\.\S+)?\s+import\b"
        r"|import\s+" + escaped + r"(?:\.\S+)?(?:\s|,|$))",
        re.MULTILINE,
    )


def _npm_pattern(escaped: str) -> re.Pattern[str]:
    return re.compile(
        r"""(?:require\(|from\s+|import\s*\()\s*['"]"""
        + escaped + r"""(?:/[^'"]*)?['"]""",
    )


def _pub_pattern(escaped: str) -> re.Pattern[str]:
    return re.compile(r"""import\s+['"]package:""" + escaped + r"/")


def _rubygems_pattern(escaped: str) -> re.Pattern[str]:
    return re.compile(
        r"""require(?:_relative)?\s+['"]""" + escaped + r"""(?:/[^'"]*)?['"]""",
    )


def _go_pattern(escaped: str) -> re.Pattern[str]:
    return re.compile(r'"' + escaped + r'(?:/[^"]*)?"')


def _maven_pattern(escaped: str) -> re.Pattern[str]:
    return re.compile(r"\bimport\s+(?:static\s+)?" + escaped + r"\.")


def _crates_pattern(escaped: str) -> re.Pattern[str]:
    return re.compile(r"\b(?:use|extern\s+crate)\s+" + escaped + r"\b")


def _packagist_pattern(escaped: str) -> re.Pattern[str]:
    return re.compile(r"\buse\s+[^;]*" + escaped, re.IGNORECASE)


def _hex_pattern(escaped: str) -> re.Pattern[str]:
    return re.compile(r"\b(?:alias|import|use)\s+" + escaped + r"\b")


def _nuget_pattern(escaped: str) -> re.Pattern[str]:
    return re.compile(r"\busing\s+" + escaped + r"[;.]")


def _same_name(package_name: str) -> list[str]:
    """npm / Pub / Go / NuGet はパッケージ名がそのままソース内識別子になる。"""
    return [package_name]


@dataclass(frozen=True)
class EcosystemRule:
    """エコシステム1つぶんの到達可能性の判定規則。

    拡張子・候補名の生成・import 文の正規表現を1か所にまとめる（以前は3つの表に分かれ、
    エコシステムを足すとき、3か所の更新が要った）。
    """

    # 走査対象のソースファイルの拡張子
    extensions: tuple[str, ...]
    # `import / use` の文を探す正規表現を作る関数（エスケープ済みの識別子を受け取る）
    pattern: Callable[[str], re.Pattern[str]]
    # パッケージ名から、ソース内の識別子の候補を作る関数
    candidates: Callable[[str], list[str]] = _same_name


# 新しいエコシステムは、ここに1件足すだけにする（開放閉鎖の原則）
_RULES: dict[str, EcosystemRule] = {
    Ecosystem.PYPI: EcosystemRule((".py",), _pypi_pattern, _pypi_candidates),
    Ecosystem.NPM: EcosystemRule((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"), _npm_pattern),
    Ecosystem.NUGET: EcosystemRule((".cs",), _nuget_pattern),
    Ecosystem.PUB: EcosystemRule((".dart",), _pub_pattern),
    Ecosystem.GO: EcosystemRule((".go",), _go_pattern),
    Ecosystem.MAVEN: EcosystemRule((".java", ".kt"), _maven_pattern, _maven_candidates),
    Ecosystem.RUBYGEMS: EcosystemRule((".rb",), _rubygems_pattern, _rubygems_candidates),
    Ecosystem.CRATES_IO: EcosystemRule((".rs",), _crates_pattern, _crates_candidates),
    Ecosystem.PACKAGIST: EcosystemRule((".php",), _packagist_pattern, _packagist_candidates),
    Ecosystem.HEX: EcosystemRule((".ex", ".exs"), _hex_pattern, _hex_candidates),
}

# エコシステムごとの走査対象ファイル拡張子（呼び出し側が、取得するファイルを絞るのに使う）
SOURCE_EXTENSIONS: dict[str, tuple[str, ...]] = {
    ecosystem: rule.extensions for ecosystem, rule in _RULES.items()
}


def check_reachability(
    ecosystem: str, package_name: str, source_files: dict[str, str],
) -> Reachability:
    """ソースファイル群の中で、指定パッケージが import/use されているか判定する。

    Args:
        ecosystem: DEPSCAN のエコシステム名（例: "PyPI"）
        package_name: パッケージ名（ロックファイルに記載の形式）
        source_files: {ファイルパス: 内容} の辞書。呼び出し側で該当拡張子
            （`SOURCE_EXTENSIONS[ecosystem]`）に絞り込んだものを渡す想定

    Returns:
        "reachable" / "unreachable" / "unknown"
        （source_files が空＝該当拡張子のソースを取得できなかった場合は "unknown"）
    """
    if not source_files:
        return Reachability.UNKNOWN

    rule = _RULES.get(ecosystem)
    if rule is None:
        raise ValueError(f"Unsupported ecosystem for reachability check: {ecosystem}")
    patterns = [rule.pattern(re.escape(c)) for c in rule.candidates(package_name)]

    for content in source_files.values():
        if any(p.search(content) for p in patterns):
            return Reachability.REACHABLE

    return Reachability.UNREACHABLE
