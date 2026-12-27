"""pubspec.lock（Dart / Flutter）パーサー。"""
import yaml

from app.core.ecosystem import Ecosystem
from app.core.manifest_parsers.base import DependencyRef, ManifestParseError


def parse_pubspec_lock(content: str) -> list[DependencyRef]:
    try:
        data = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise ManifestParseError(f"parse error: {exc}") from exc

    if not isinstance(data, dict):
        raise ManifestParseError("the top level is not a mapping")

    packages = data.get("packages")
    if not isinstance(packages, dict):
        return []

    refs: list[DependencyRef] = []
    for name, info in packages.items():
        if not isinstance(info, dict):
            continue
        version = info.get("version")
        if version:
            refs.append(DependencyRef(Ecosystem.PUB, name, str(version)))
    return refs
