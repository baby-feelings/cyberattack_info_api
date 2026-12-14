"""`Settings` の部品（ドメイン別）。フィールドは重複しない（test_config_groups.py）。"""
from app.core.config_groups.auth import AuthSettings
from app.core.config_groups.core import CoreSettings
from app.core.config_groups.crawlers import CrawlerSettings
from app.core.config_groups.defense import DefenseSettings
from app.core.config_groups.github import GitHubSettings
from app.core.config_groups.posture import PostureSettings

__all__ = [
    "AuthSettings", "CoreSettings", "CrawlerSettings", "DefenseSettings", "GitHubSettings",
    "PostureSettings",
]
