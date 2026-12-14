"""Ecosystem（エコシステム名の列挙型）と、各表の整合性テスト。

エコシステムを足すとき、到達可能性の規則・purl の種類・OSV の人気パッケージの足し忘れを検出する。
"""
import json

from app.core.ecosystem import Ecosystem
from app.depscan.export import sbom
from app.depscan.scan import reachability, registry_client
from app.osv.packages import POPULAR_PACKAGES


def test_values_are_the_osv_ecosystem_names_used_in_db_and_json():
    assert Ecosystem.CRATES_IO == "crates.io"
    assert json.dumps({"e": Ecosystem.NPM}) == '{"e": "npm"}'
    assert {e.value for e in Ecosystem} == {
        "PyPI", "npm", "Go", "Maven", "RubyGems", "NuGet", "crates.io", "Packagist", "Hex", "Pub",
    }


def test_every_ecosystem_has_a_reachability_rule_a_purl_type_and_popular_packages():
    all_names = {e.value for e in Ecosystem}
    assert set(reachability._RULES) == all_names
    assert set(sbom._ECOSYSTEM_TO_PURL_TYPE) == all_names
    assert set(POPULAR_PACKAGES) == all_names


def test_registry_resolvers_are_a_known_subset():
    # 最新版を引けるレジストリは一部のみ（無いものは、修正版を補わない設計）
    assert set(registry_client._RESOLVERS) <= {e.value for e in Ecosystem}
    assert set(registry_client._RESOLVERS) == {"PyPI", "npm", "RubyGems", "crates.io", "Pub"}


def test_string_keys_still_find_enum_keyed_tables():
    # DB から読んだ素の文字列でも、列挙型のキーの表を引ける（StrEnum の等価・ハッシュ）
    assert reachability._RULES["PyPI"] is reachability._RULES[Ecosystem.PYPI]
    assert sbom._ECOSYSTEM_TO_PURL_TYPE["crates.io"] == "cargo"
