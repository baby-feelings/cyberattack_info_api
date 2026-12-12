"""パッケージのエコシステム名（OSV の表記）。

値は DB・JSON に保存される文字列そのもの（`Ecosystem.NPM == "npm"`）なので、列や API は変わらない。
到達可能性・レジストリ・purl・OSV の人気パッケージの表は、関心が別なので束ねず、
キーだけをこの列挙型にそろえる。足し忘れは `tests/core/test_ecosystem.py` が検出する。
"""
from enum import StrEnum


class Ecosystem(StrEnum):
    """DEPSCAN・OSV が扱うエコシステム。"""

    PYPI = "PyPI"
    NPM = "npm"
    GO = "Go"
    MAVEN = "Maven"
    RUBYGEMS = "RubyGems"
    NUGET = "NuGet"
    CRATES_IO = "crates.io"
    PACKAGIST = "Packagist"
    HEX = "Hex"
    PUB = "Pub"
