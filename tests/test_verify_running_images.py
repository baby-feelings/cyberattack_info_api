"""deploy/verify_running_images.sh の確認: 宣言と違うイメージが動いていたら失敗する（Issue #793）。

設定ファイルの版を直しても、コンテナが作り直されなければ、古い版が動き続ける。
`docker` を偽の関数に置き換えて、判定だけを確かめる。
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "verify_running_images.sh"


def _bash() -> str:
    """Windows の `bash` は WSL を指すことがあるため、Git に付属のものを使う。"""
    git = shutil.which("git")
    # git.exe の場所は `cmd/` か `mingw64/bin/` なので、上の階層をたどって探す
    for folder in Path(git).parents if git else ():
        if (bundled := folder / "bin" / "bash.exe").exists():
            return str(bundled)
    return "bash"


def _run(running: dict[str, str], declared: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """サービスごとの宣言と稼働中のイメージを与えて、スクリプトを実行する。"""
    config = json.dumps({"services": {n: {"image": i} for n, i in declared.items()}})
    inspect = "".join(f'"id-{n}") echo "{i}" ;; ' for n, i in running.items())
    ps = "".join(f'"{n}") echo "id-{n}" ;; ' for n in running)
    fake = f"""
python3() {{ "{Path(sys.executable).as_posix()}" "$@"; }}
docker() {{
  if [ "$1" = inspect ]; then
    case "${{@: -1}}" in {inspect}*) return 1 ;; esac
  elif [ "$2" = config ]; then
    echo '{config}'
  else
    case "$4" in {ps}*) : ;; esac
  fi
}}
"""
    body = fake + SCRIPT.read_text(encoding="utf-8")
    return subprocess.run(  # noqa: S603
        [_bash(), "-s"], input=body.encode(), capture_output=True, check=False,
    )


def test_passes_when_every_service_runs_the_declared_image():
    images = {"web": "caddy:2.11.9-alpine", "graf": "grafana/grafana:13.4.1"}
    assert _run(images, images).returncode == 0


@pytest.mark.parametrize("running", [
    {"web": "caddy:2.11.8-alpine"},  # 古い版のまま
    {},  # 動いていない
])
def test_fails_and_names_the_service(running):
    result = _run(running, {"web": "caddy:2.11.9-alpine"})

    assert result.returncode != 0
    assert "web" in result.stdout.decode()


def test_the_deploy_script_runs_the_check_after_starting_containers():
    text = (ROOT / "deploy" / "deploy_to_oci.ps1").read_text(encoding="utf-8")
    assert text.index("docker compose up -d") < text.index("bash verify_running_images.sh")
    assert "./verify_running_images.sh" in text  # 転送の対象


def test_the_script_has_unix_line_endings():
    assert b"\r\n" not in SCRIPT.read_bytes()
