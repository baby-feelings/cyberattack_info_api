"""Cargo.lock（Rust / crates.io）パーサー。

TOML 形式。標準ライブラリ tomllib（Python 3.11+）で読む。
"""
import tomllib

from app.core.ecosystem import Ecosystem
from app.core.manifest_parsers.base import DependencyRef, ManifestParseError


def parse_cargo_lock(content: str) -> list[DependencyRef]:
    try:
        data = tomllib.loads(content)
    except tomllib.TOMLDecodeError as exc:
        raise ManifestParseError(f"parse error: {exc}") from exc

    refs: list[DependencyRef] = []
    for package in data.get("package", []):
        if not isinstance(package, dict):
            continue
        name = package.get("name")
        version = package.get("version")
        if name and version:
            refs.append(DependencyRef(Ecosystem.CRATES_IO, name, version))
    return refs
