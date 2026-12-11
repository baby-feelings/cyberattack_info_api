"""シークレットの失効・ローテーションの手順書（Issue #667）の、リンク切れ・食い違いを防ぐテスト。

通知（API）と画面（ダッシュボード）が、同じ手順書を指し、その文書が実在すること。
"""
from pathlib import Path

from app.core.notifications.dashboard_links import SECRET_ROTATION_GUIDE_URL

_ROOT = Path(__file__).resolve().parents[1]
_GUIDE = _ROOT / "docs" / "secret-rotation.md"
_DASHBOARD_CONFIG = _ROOT / "dashboard" / "src" / "components" / "posture" / "postureConfig.ts"
# docs/ の各ファイルの行数の上限（ドキュメントの規約）
_MAX_DOC_LINES = 200


def test_guide_url_points_to_the_guide_in_this_repository():
    assert SECRET_ROTATION_GUIDE_URL.startswith(
        "https://github.com/baby-feelings/cyberattack_info_api/blob/main/",
    )
    relative = SECRET_ROTATION_GUIDE_URL.split("/blob/main/", 1)[1]
    assert (_ROOT / relative).is_file(), f"手順書が実在しない: {relative}"


def test_dashboard_links_to_the_same_guide_as_the_notifications():
    config = _DASHBOARD_CONFIG.read_text(encoding="utf-8")
    assert f"'{SECRET_ROTATION_GUIDE_URL}'" in config


def test_guide_stays_within_the_doc_line_limit():
    assert len(_GUIDE.read_text(encoding="utf-8").splitlines()) <= _MAX_DOC_LINES
