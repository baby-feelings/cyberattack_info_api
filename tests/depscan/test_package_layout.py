"""`app/depscan/` のサブパッケージ構成のテスト（移動だけのリファクタリングの取りこぼしを防ぐ）。

共通の土台（models・schemas・repository・inventory）は直下に残し、それ以外は役割ごとの
サブパッケージ（scan・issues・export・api）に置く。古い場所に、同名のモジュールが残らないことも確かめる。
"""
import importlib

import pytest

LAYOUT = {
    "scan": [
        "crawler", "user_scan", "manifests", "finding_builder", "reachability",
        "reachability_scan", "registry_client", "source_files",
    ],
    "issues": ["issue_management", "notifier"],
    "export": ["sbom", "sbom_router"],
    "api": ["router", "stats_router", "asset_context_router", "filters", "priority"],
}
BASE = ["models", "schemas", "repository", "inventory"]

MOVED = [(sub, mod) for sub, mods in LAYOUT.items() for mod in mods]


@pytest.mark.parametrize(("sub", "mod"), MOVED)
def test_moved_module_is_importable_from_its_subpackage(sub: str, mod: str) -> None:
    importlib.import_module(f"app.depscan.{sub}.{mod}")


@pytest.mark.parametrize(("sub", "mod"), MOVED)
def test_moved_module_no_longer_exists_at_the_old_path(sub: str, mod: str) -> None:
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module(f"app.depscan.{mod}")


@pytest.mark.parametrize("mod", BASE)
def test_shared_base_modules_stay_at_the_top(mod: str) -> None:
    importlib.import_module(f"app.depscan.{mod}")
