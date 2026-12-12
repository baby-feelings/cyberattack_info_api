"""態勢管理のパッケージ配置の検査（`app/posture/` にまとめる）。

移動後に、旧パスが残っていないこと（取り込み・Alembic・設定）を固定する。
"""
import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_POSTURE = (
    "sla", "finding_exceptions", "github_alerts", "repo_audit", "external_monitor",
    "commit_watch", "access_probe", "audit", "project_sync",
)
_OLD_IMPORT = re.compile(rf"\bapp\.({'|'.join(_POSTURE)})\b")
# 検査から除く（このテスト自身と、過去の計画書・設計書は履歴として残す）
_SKIP_PARTS = {"__pycache__", "node_modules", ".venv", "htmlcov", "superpowers"}


def test_posture_packages_live_under_app_posture():
    for name in _POSTURE:
        assert (_ROOT / "app" / "posture" / name / "__init__.py").is_file(), name
        assert not (_ROOT / "app" / name).exists(), f"旧パスが残っている: app/{name}"
        assert (_ROOT / "tests" / "posture" / name).is_dir(), name
        assert not (_ROOT / "tests" / name).exists(), f"旧パスが残っている: tests/{name}"


def test_no_old_import_paths_remain_in_python_sources():
    offenders = []
    for base in ("app", "tests", "alembic"):
        for path in (_ROOT / base).rglob("*.py"):
            if _SKIP_PARTS & set(path.parts) or path.name == "test_posture_layout.py":
                continue
            if _OLD_IMPORT.search(path.read_text(encoding="utf-8")):
                offenders.append(str(path.relative_to(_ROOT)))
    assert not offenders, offenders


def test_alembic_env_imports_the_moved_models():
    env = (_ROOT / "alembic" / "env.py").read_text(encoding="utf-8")
    assert "app.posture.sla" in env or "app.posture." in env
