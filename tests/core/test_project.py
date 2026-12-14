"""このプロジェクト自身の識別子（`app.core.project`）のテスト。"""
from app.core.project import PROJECT_REPO, PROJECT_REPO_URL


def test_repo_url_is_built_from_repo_name() -> None:
    assert PROJECT_REPO == "baby-feelings/cyberattack_info_api"
    assert PROJECT_REPO_URL == "https://github.com/baby-feelings/cyberattack_info_api"
