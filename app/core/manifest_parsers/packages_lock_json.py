"""packages.lock.json（NuGet）パーサー。

`dotnet restore --use-lock-file` で生成される形式。
ターゲットフレームワークごとにネストした "dependencies" から解決済みバージョンを抽出する。
"""
from app.core.ecosystem import Ecosystem
from app.core.manifest_parsers.base import DependencyRef, load_json_object


def parse_packages_lock_json(content: str) -> list[DependencyRef]:
    data = load_json_object(content)

    dependencies = data.get("dependencies")
    if not isinstance(dependencies, dict):
        return []

    seen: set[tuple[str, str]] = set()
    refs: list[DependencyRef] = []
    for framework_deps in dependencies.values():
        if not isinstance(framework_deps, dict):
            continue
        for name, info in framework_deps.items():
            if not isinstance(info, dict):
                continue
            resolved = info.get("resolved")
            if not resolved:
                continue
            key = (name, resolved)
            if key not in seen:
                seen.add(key)
                refs.append(DependencyRef(Ecosystem.NUGET, name, resolved))
    return refs
