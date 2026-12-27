"""composer.lock（PHP / Packagist）パーサー。"""
from app.core.ecosystem import Ecosystem
from app.core.manifest_parsers.base import DependencyRef, load_json_object


def parse_composer_lock(content: str) -> list[DependencyRef]:
    data = load_json_object(content)

    refs: list[DependencyRef] = []
    for key in ("packages", "packages-dev"):
        for pkg in data.get(key) or []:
            if not isinstance(pkg, dict):
                continue
            name = pkg.get("name")
            version = (pkg.get("version") or "").lstrip("v")
            if name and version:
                refs.append(DependencyRef(Ecosystem.PACKAGIST, name, version))
    return refs
