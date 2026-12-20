"""app.codescan.scanners.CryptoScanner（弱い暗号の診断。Issue #726）のテスト。

ルール自体の正例・誤検知の除外は、`crypto_samples/` を `semgrep --test` で検証する
（Semgrep が無い環境〈Windows 等〉では、その1件だけを飛ばす）。
"""
import os

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("GITHUB_USERNAME", "test-github-user")

import shutil  # noqa: E402
import subprocess  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest.mock import patch  # noqa: E402

import pytest  # noqa: E402

from app.codescan.scanners import CryptoScanner, SemgrepScanner, default_scanners  # noqa: E402
from app.codescan.scanners.crypto import (  # noqa: E402
    CRYPTO_EXCLUDED_PATHS,
    CRYPTO_RULE_ID_PREFIX,
    CRYPTO_RULES_FILE,
)

_SAMPLES_DIR = Path(__file__).parent / "crypto_samples"


def _raw(check_id: str = "app.codescan.crypto_rules.weak-hash-python") -> dict:
    """Semgrep の JSON 出力（1件）。"""
    return {"results": [{
        "check_id": check_id,
        "path": "/tmp/repo/src/hash.py",
        "start": {"line": 3}, "end": {"line": 3},
        "extra": {
            "message": "MD5 は使えません", "severity": "WARNING", "lines": "hashlib.md5(x)",
            "metadata": {"cwe": ["CWE-328: Use of Weak Hash"], "owasp": ["A02:2021"]},
        },
    }]}


class TestConfiguration:
    def test_rules_file_exists_in_the_app_package(self):
        assert CRYPTO_RULES_FILE.is_file()
        assert "app" in CRYPTO_RULES_FILE.parts

    def test_command_uses_only_the_crypto_rules_and_excludes_tests(self):
        command = CryptoScanner().command("/tmp/repo")
        assert f"--config={CRYPTO_RULES_FILE}" in command
        # 標準ルール（SemgrepScanner の担当）は、ここでは読まない
        assert "--config=p/security-audit" not in command
        for pattern in CRYPTO_EXCLUDED_PATHS:
            assert f"--exclude={pattern}" in command
        assert command[-1] == "/tmp/repo"

    def test_semgrep_scanner_command_is_unchanged(self):
        command = SemgrepScanner().command("/tmp/repo")
        assert "--config=p/security-audit" in command
        assert "--config=p/secrets" in command
        assert not [c for c in command if c.startswith("--exclude")]

    def test_runs_as_an_independent_scanner(self):
        names = [scanner.name for scanner in default_scanners()]
        assert "crypto" in names
        assert names.count("semgrep") == 1


class TestParse:
    def test_records_are_tagged_with_the_crypto_tool_and_short_rule_id(self):
        records = CryptoScanner().parse("o/r", _raw(), "/tmp/repo")
        assert len(records) == 1
        record = records[0]
        assert record["tool"] == "crypto"
        assert record["rule_id"] == f"{CRYPTO_RULE_ID_PREFIX}:weak-hash-python"
        assert record["file_path"] == "src/hash.py"
        assert record["severity"] == "WARNING"
        assert record["cwe_ids"] == ["CWE-328: Use of Weak Hash"]

    def test_semgrep_scanner_keeps_its_tool_and_rule_id(self):
        record = SemgrepScanner().parse("o/r", _raw("python.lang.x"), "/tmp/repo")[0]
        assert record["tool"] == "semgrep"
        assert record["rule_id"] == "python.lang.x"

    def test_no_results_gives_no_records(self):
        assert CryptoScanner().parse("o/r", {}, "/tmp/repo") == []


class TestRun:
    def test_run_passes_the_built_command_to_subprocess(self):
        completed = subprocess.CompletedProcess(args=[], returncode=0, stdout="{}", stderr="")
        with patch("subprocess.run", return_value=completed) as mock_run:
            assert CryptoScanner().run("/tmp/repo") == {}
        assert mock_run.call_args.args[0] == CryptoScanner().command("/tmp/repo")


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep が無い環境では飛ばす")
def test_rules_match_the_annotated_samples(tmp_path):
    """`# ruleid:` の行は検知され、`# ok:` の行は検知されない。

    `semgrep --test` は、ルールとサンプルが同じフォルダにあることを求める（一時フォルダへ集める）。
    """
    shutil.copy(CRYPTO_RULES_FILE, tmp_path)
    for sample in _SAMPLES_DIR.iterdir():
        shutil.copy(sample, tmp_path)
    result = subprocess.run(  # noqa: S603
        [  # noqa: S607
            "semgrep", "--test", "--metrics=off", str(tmp_path),
        ],
        capture_output=True, text=True, check=False, timeout=300,
    )
    assert result.returncode == 0, result.stdout + result.stderr
