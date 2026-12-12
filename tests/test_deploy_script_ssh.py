"""deploy_to_oci.ps1 の確認: SSH のホスト鍵の確認を切らない。

`StrictHostKeyChecking=no` だと、初回や鍵が変わったときも、確認なしで接続する。
なりすましのサーバーに、本番のコードや設定を送るおそれがあるため、確認を有効にする。
"""
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "deploy_to_oci.ps1"


def _text() -> str:
    return SCRIPT.read_text(encoding="utf-8")


def test_does_not_disable_host_key_checking():
    assert "StrictHostKeyChecking=no" not in _text()


def test_ssh_and_scp_both_verify_the_host_key():
    starts = ("$SshCmd =", "$ScpCmd =")
    lines = [ln for ln in _text().splitlines() if ln.lstrip().startswith(starts)]
    assert len(lines) == 2
    assert all("StrictHostKeyChecking=yes" in ln for ln in lines)
