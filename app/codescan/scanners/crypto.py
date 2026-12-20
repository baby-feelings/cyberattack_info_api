"""弱い暗号の使い方の診断（Issue #726。MD5・DES・ECB・短い RSA 鍵・証明書検証の無効化など）。

Semgrep のカスタムルール（`app/codescan/crypto_rules/weak-crypto.yml`）を、`SemgrepBasedScanner` の
仕組みで実行する。標準ルール（`p/security-audit`）とは別のツールとして記録するため、
検知の一覧・通知・Issue の起票で「暗号の棚卸し」として分けて見られる。
"""
from pathlib import Path

from app.codescan.scanners.semgrep import SemgrepBasedScanner

# ルールファイル（このパッケージの隣の `crypto_rules/`。Docker イメージには `app/` ごと入る）
CRYPTO_RULES_FILE = Path(__file__).resolve().parent.parent / "crypto_rules" / "weak-crypto.yml"

# 検査しないパス（`--exclude` のパターン）。テスト・モック・依存・生成物は、
# テスト用の弱い暗号や固定値が普通に出るため、誤検知の元になる
CRYPTO_EXCLUDED_PATHS: tuple[str, ...] = (
    "test", "tests", "__tests__", "__mocks__", "e2e", "fixtures", "testdata",
    "*.test.*", "*.spec.*", "*_test.*", "test_*.py", "conftest.py",
    "node_modules", "vendor", "dist", "build", ".venv", "venv", ".dart_tool", ".next",
)

# `rule_id` の接頭辞（他ツールの ID との衝突を避ける。`iac:` と同じ流儀）
CRYPTO_RULE_ID_PREFIX = "crypto"


class CryptoScanner(SemgrepBasedScanner):
    """弱い暗号の使い方の診断。実行・変換は共通の土台と同じで、ルールと除外だけが違う。"""

    name = "crypto"
    label = "暗号"
    description = "弱いハッシュ・ECB・短い RSA 鍵・証明書検証の無効化など"
    configs = (str(CRYPTO_RULES_FILE),)
    excludes = CRYPTO_EXCLUDED_PATHS

    @staticmethod
    def rule_id_of(check_id: str) -> str:
        """`check_id` はルールファイルのパスを含む長い名前になるため、末尾のルール名だけを残す。"""
        return f"{CRYPTO_RULE_ID_PREFIX}:{check_id.rsplit('.', 1)[-1]}"
