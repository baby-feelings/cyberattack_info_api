"""daily-crawl.yml の確認: 手動実行（workflow_dispatch）は、強制実行にする。

重複を飛ばす窓は 24 時間なので、強制にしないと、手動実行が黙って飛ばされる。
"""
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "daily-crawl.yml"


def _admin_curl_lines() -> list[str]:
    lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
    return [ln for ln in lines if "/admin/" in ln and "curl" in ln]


def test_every_admin_call_passes_force_from_the_trigger():
    calls = _admin_curl_lines()
    assert len(calls) == 5  # KEV・OSV・DEPSCAN・CODESCAN・DEPSOPS
    assert all("force=${{ github.event_name == 'workflow_dispatch' }}" in ln for ln in calls)
