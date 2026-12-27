"""deploy/report_running_images.sh の確認: サービス名とイメージ名だけを、鍵をつけて送る。

`docker` と `curl` を偽の関数に置き換えて、送る内容だけを確かめる。
"""
import json
import subprocess
import sys
from pathlib import Path

from tests.test_verify_running_images import ROOT, _bash

SCRIPT = ROOT / "deploy" / "report_running_images.sh"
INSTALL = ROOT / "deploy" / "install_running_report.sh"
TOKEN = "k" * 40


def _run(tmp_path: Path, config: str) -> subprocess.CompletedProcess[bytes]:
    (tmp_path / "report.env").write_bytes(config.encode())
    out = tmp_path.as_posix()
    fake = f"""
export REPORT_CONFIG="{out}/report.env"
python3() {{ "{Path(sys.executable).as_posix()}" "$@"; }}
docker() {{
  if [ "$1" = compose ]; then printf 'c1\\nc2\\n'; return; fi
  case "${{@: -1}}" in c1) echo "web caddy:2" ;; c2) echo "db postgres:16" ;; esac
}}
curl() {{ printf '%s\\n' "$@" > "{out}/args"; cat > "{out}/stdin"; }}
"""
    # スクリプトは自分の置き場所へ移るため、テストでは、その 1 行だけを外す
    body = fake + SCRIPT.read_text(encoding="utf-8").replace('cd "$(dirname "$0")"\n', "")
    return subprocess.run(  # noqa: S603
        [_bash(), "-s"], input=body.encode(), capture_output=True, check=False,
    )


def test_sends_only_service_and_image_with_the_token_on_stdin(tmp_path):
    # CRLF の設定ファイルでも読める
    result = _run(tmp_path, f"REPORT_URL=https://api.example/r\r\nREPORT_TOKEN={TOKEN}\r\n")

    assert result.returncode == 0, result.stderr.decode(errors="replace")
    args = (tmp_path / "args").read_text(encoding="utf-8").splitlines()
    assert args[-1] == "https://api.example/r"
    assert json.loads(args[args.index("--data-binary") + 1]) == {"services": [
        {"service": "web", "image": "caddy:2"}, {"service": "db", "image": "postgres:16"},
    ]}
    # 鍵は、プロセス一覧に見える引数に入れない
    assert TOKEN not in "".join(args)
    assert TOKEN in (tmp_path / "stdin").read_text(encoding="utf-8")


def test_fails_without_the_settings(tmp_path):
    result = _run(tmp_path, "REPORT_URL=\n")
    assert result.returncode != 0
    assert not (tmp_path / "args").exists()


def test_the_deploy_script_installs_the_report_after_the_containers_start():
    text = (ROOT / "deploy" / "deploy_to_oci.ps1").read_text(encoding="utf-8")
    for name in (SCRIPT.name, INSTALL.name):
        assert f"./{name}" in text  # 転送の対象
    assert text.index("docker compose up -d") < text.index(f"bash {INSTALL.name}")


def test_the_scripts_have_unix_line_endings():
    assert b"\r\n" not in SCRIPT.read_bytes() + INSTALL.read_bytes()
