"""復旧演習を忘れないための、半年ごとの Issue 自動起票ワークフローの検査（Issue #616 の後続）。

ワークフロー自体は GitHub 上でしか動かないため、壊れやすい前提（周期・権限・重複防止・
手順書へのリンク）を、ファイルの中身で固定する。
"""
from pathlib import Path

import yaml

_ROOT = Path(__file__).resolve().parents[1]
_WORKFLOW = _ROOT / ".github" / "workflows" / "resilience-drill-reminder.yml"


def _load() -> dict:
    # YAML では `on` が真偽値 True に変換されるため、キーは True で引く
    return yaml.safe_load(_WORKFLOW.read_text(encoding="utf-8"))


def _run_script() -> str:
    jobs = _load()["jobs"]
    return "\n".join(
        step.get("run", "") for job in jobs.values() for step in job.get("steps", [])
    )


def test_runs_every_half_year_and_can_be_started_manually():
    triggers = _load()[True]
    crons = [s["cron"] for s in triggers["schedule"]]
    # 1 月と 7 月の 1 日（半年に 1 回）
    assert crons == ["0 0 1 1,7 *"]
    assert "workflow_dispatch" in triggers


def test_has_least_privilege_permissions():
    wf = _load()
    assert wf["permissions"] == {"contents": "read"}
    job = next(iter(wf["jobs"].values()))
    assert job["permissions"] == {"contents": "read", "issues": "write"}


def test_skips_when_an_open_drill_issue_already_exists():
    script = _run_script()
    # 前回の Issue が閉じられていない場合は、重複して立てない
    assert "gh issue list" in script
    assert "--state open" in script
    assert "gh issue create" in script


def test_issue_body_file_exists_and_points_to_the_runbook():
    # 本文は別ファイル（--body-file）。チェックリストと、手順書へのリンクを含む
    assert "--body-file .github/resilience-drill-issue.md" in _run_script()
    body = (_ROOT / ".github" / "resilience-drill-issue.md").read_text(encoding="utf-8")
    assert "docs/resilience.md" in body
    assert "- [ ]" in body
    assert (_ROOT / "docs" / "resilience.md").is_file()
