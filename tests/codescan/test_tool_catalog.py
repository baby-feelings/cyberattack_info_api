"""検査の種類の登録（ScanToolCatalog）のテスト。"""
import pytest

from app.codescan.scanners import default_scanners
from app.codescan.tool_catalog import ScanToolCatalog, default_catalog


def test_infos_follow_scanner_order() -> None:
    """一覧の順序は、スキャナーの登録順に従う。"""
    names = [info.name for info in default_catalog().infos()]
    assert names == [s.name for s in default_scanners()]
    assert names == ["semgrep", "crypto", "gitleaks", "zizmor", "iac"]


def test_every_scanner_declares_label_and_description() -> None:
    """全スキャナーが、画面用のラベルと説明を持つ（空でない）。"""
    for info in default_catalog().infos():
        assert info.label.strip(), info.name
        assert info.description.strip(), info.name


def test_names_and_require() -> None:
    catalog = ScanToolCatalog(default_scanners())
    assert catalog.names() == frozenset({"semgrep", "crypto", "gitleaks", "zizmor", "iac"})
    assert catalog.require("crypto") == "crypto"


def test_require_rejects_unknown() -> None:
    """登録にない名前は、早めに失敗させる。"""
    with pytest.raises(ValueError):
        default_catalog().require("unknown")
