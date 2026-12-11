"""app.core.findings.finding_repository（検知リポジトリの共通の基底クラス）のテスト。

upsert・保持期間の削除の挙動そのものは、各ドメイン（DEPSCAN・CODESCAN）のリポジトリのテストが
固定している。ここでは、2 つのリポジトリが同じ骨格を共有していること（重複を戻さないこと）と、
再発時のフックの既定を確かめる。
"""
import os

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("GITHUB_USERNAME", "test-github-user")

from app.codescan.repository import CodeFindingRepository  # noqa: E402
from app.core.findings.finding_repository import FindingRepository  # noqa: E402
from app.depscan.repository import DependencyFindingRepository  # noqa: E402


def test_both_domain_repositories_share_the_base_skeleton():
    assert issubclass(DependencyFindingRepository, FindingRepository)
    assert issubclass(CodeFindingRepository, FindingRepository)


def test_upsert_is_defined_once_in_the_base_not_in_the_subclasses():
    # 骨格が各ドメインに写し戻されたら（重複が復活したら）ここで気づく
    assert "upsert" not in DependencyFindingRepository.__dict__
    assert "upsert" not in CodeFindingRepository.__dict__
    assert "delete_old_resolved" not in DependencyFindingRepository.__dict__
    assert "delete_old_resolved" not in CodeFindingRepository.__dict__


def test_on_reopen_hook_does_nothing_by_default_and_depscan_overrides_it():
    assert CodeFindingRepository._on_reopen is FindingRepository._on_reopen
    assert DependencyFindingRepository._on_reopen is not FindingRepository._on_reopen


def test_retention_days_comes_from_each_domains_setting():
    # 保持日数は属性名の文字列ではなく、メソッドで settings の属性を直接読む（誤字は mypy で気づく）
    from app.core.config import settings

    assert DependencyFindingRepository(None)._retention_days() == settings.DEPSCAN_RETENTION_DAYS  # type: ignore[arg-type]
    assert CodeFindingRepository(None)._retention_days() == settings.CODESCAN_RETENTION_DAYS  # type: ignore[arg-type]


def test_retention_days_setting_name_attribute_is_gone():
    assert not hasattr(FindingRepository, "retention_days_setting")
