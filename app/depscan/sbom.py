"""DEPSCAN検知結果のSBOM（Software Bill of Materials）エクスポート（Issue #133）。

CycloneDX 1.5・SPDX 2.3 形式でのエクスポートに対応する。パッケージ識別には
purl（Package URL、https://github.com/package-url/purl-spec）を使用し、他の
SBOM/SCAツールとの相互運用性を高める。

対応範囲: エクスポート（読み取り専用）のみ。外部SBOMの入力受け付け・VEX状態
拡張はIssue #133本文の別提案として、必要になったタイミングで別途対応する
（スコープ外）。
"""
import urllib.parse
from collections.abc import Mapping, Sequence
from typing import Any
from uuid import uuid4

from app.core.db_utils import now_utc
from app.core.ecosystem import Ecosystem
from app.core.osv_client import osv_vulnerability_url
from app.depscan.models import DependencyFinding, RepoDependency

# エコシステム名 → purl type のマッピング（package-url/purl-spec の既知タイプに準拠）
_ECOSYSTEM_TO_PURL_TYPE: dict[str, str] = {
    Ecosystem.PYPI: "pypi",
    Ecosystem.NPM: "npm",
    Ecosystem.GO: "golang",
    Ecosystem.MAVEN: "maven",
    Ecosystem.RUBYGEMS: "gem",
    Ecosystem.NUGET: "nuget",
    Ecosystem.CRATES_IO: "cargo",
    Ecosystem.PACKAGIST: "composer",
    Ecosystem.HEX: "hex",
    Ecosystem.PUB: "pub",
}


def build_purl(ecosystem: str, package_name: str, version: str) -> str:
    """パッケージ情報からpurl文字列を組み立てる（best-effort）。

    namespace/name分割が必要なエコシステム（Maven: groupId:artifactId、
    Packagist: vendor/name、npm: @scope/name）はここで分解する。それ以外
    （Go等）は完全な識別子をそのままnameとして扱う（購入者側ツールの多くも
    同様の単純化を行っており、実務上十分な精度）。
    """
    purl_type = _ECOSYSTEM_TO_PURL_TYPE.get(ecosystem, ecosystem.lower())
    namespace: str | None = None
    name = package_name

    if ecosystem == Ecosystem.MAVEN and ":" in package_name:
        namespace, name = package_name.split(":", 1)
    elif ecosystem == Ecosystem.PACKAGIST and "/" in package_name:
        namespace, name = package_name.split("/", 1)
    elif ecosystem == Ecosystem.NPM and package_name.startswith("@") and "/" in package_name:
        namespace, name = package_name[1:].split("/", 1)
    elif ecosystem == Ecosystem.PYPI:
        # PyPI正規化ルール（PEP 503）: 大文字小文字・区切り文字（_ . -）の違いを無視する
        name = package_name.lower().replace("_", "-").replace(".", "-")

    encoded_name = urllib.parse.quote(name, safe="")
    version_part = f"@{urllib.parse.quote(version, safe='')}" if version else ""
    if namespace:
        encoded_namespace = urllib.parse.quote(namespace, safe="")
        return f"pkg:{purl_type}/{encoded_namespace}/{encoded_name}{version_part}"
    return f"pkg:{purl_type}/{encoded_name}{version_part}"


def _add_component(
    components: dict[tuple[str, str, str], dict[str, Any]],
    ecosystem: str, package_name: str, version: str,
) -> str:
    """CycloneDXのcomponentを(未登録なら)追加し、そのbom-ref（purl）を返す。"""
    key = (ecosystem, package_name, version)
    if key not in components:
        purl = build_purl(ecosystem, package_name, version)
        components[key] = {
            "type": "library",
            "bom-ref": purl,
            "name": package_name,
            "version": version,
            "purl": purl,
        }
    return components[key]["bom-ref"]


# SPDX の documentNamespace の先頭（文書ごとに一意な URI にするための識別子。実在のサイトではない）
SPDX_NAMESPACE_BASE = "https://cyberattack-info-api.internal/spdx"


def _build_vulnerability(
    finding: DependencyFinding, bom_ref: str, analysis: dict[str, Any] | None,
) -> dict[str, Any]:
    """1 件の検知を、CycloneDX の vulnerability（affects で component の bom-ref を参照）にする。"""
    vuln: dict[str, Any] = {
        "id": finding.osv_id,
        "source": {"name": "OSV", "url": osv_vulnerability_url(finding.osv_id)},
        "description": finding.summary,
        "affects": [{"ref": bom_ref}],
    }
    if finding.cve_ids:
        vuln["references"] = [
            {"id": cve_id, "source": {"name": "NVD"}} for cve_id in finding.cve_ids
        ]
    if finding.severity or finding.cvss_score is not None:
        rating: dict[str, Any] = {}
        if finding.severity:
            rating["severity"] = finding.severity.lower()
        if finding.cvss_score is not None:
            rating["score"] = finding.cvss_score
            rating["method"] = "CVSSv3"
        vuln["ratings"] = [rating]
    if finding.fixed_versions:
        vuln["recommendation"] = f"Upgrade to {', '.join(finding.fixed_versions)}"
    if analysis:
        vuln["analysis"] = analysis
    return vuln


def build_cyclonedx_sbom(
    repo_full_name: str, findings: list[DependencyFinding],
    inventory: Sequence[RepoDependency] | None = None,
    analysis_by_finding: Mapping[tuple[str, str, str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """CycloneDX 1.5 JSON形式のSBOMを構築する。

    パッケージ（components）は(ecosystem, package_name, version)単位で重複排除し、
    脆弱性（vulnerabilities）は元のfindingごとに1件、affectsで該当componentの
    bom-refを参照する（1パッケージに複数CVEが紐づく場合、componentは1つにまとまり
    vulnerabilitiesだけが複数件になる）。

    `inventory`（依存の全量）を渡すと、脆弱性の有無にかかわらず使っている全依存を
    componentsに含める（SBOMとしての完全な一覧）。省略時は検知された依存のみ。

    `analysis_by_finding`（(ecosystem, package_name, osv_id) → CycloneDX の `analysis`）を渡すと、
    例外（受容・誤検知・影響なし。Issue #403）のある脆弱性に、VEX の状態を埋め込む。
    """
    components: dict[tuple[str, str, str], dict[str, Any]] = {}
    vulnerabilities: list[dict[str, Any]] = []

    for dep in inventory or ():
        _add_component(components, dep.ecosystem, dep.package_name, dep.version)

    for finding in findings:
        bom_ref = _add_component(
            components, finding.ecosystem, finding.package_name, finding.installed_version,
        )
        analysis = (analysis_by_finding or {}).get(
            (finding.ecosystem, finding.package_name, finding.osv_id),
        )
        vulnerabilities.append(_build_vulnerability(finding, bom_ref, analysis))

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now_utc().isoformat(),
            "component": {"type": "application", "name": repo_full_name},
        },
        "components": list(components.values()),
        "vulnerabilities": vulnerabilities,
    }


def build_spdx_sbom(
    repo_full_name: str, findings: list[DependencyFinding],
    inventory: Sequence[RepoDependency] | None = None,
) -> dict[str, Any]:
    """SPDX 2.3 JSON形式のSBOM（パッケージ一覧）を構築する。

    SPDX 2.3のコア仕様には脆弱性を表現する概念が無い（SPDX 3.0のSecurity
    プロファイルや別建てのVEX文書で扱うのが標準的で、Issue #133でスコープ外と
    したVEX拡張の実装が前提になる）。そのためpackagesのみを出力する
    （脆弱性検知結果自体はCycloneDX形式かGET /api/depscanで確認する）。

    `inventory`（依存の全量）を渡すと、全依存をpackagesに含める。省略時は検知された依存のみ。
    """
    seen: set[tuple[str, str, str]] = set()
    packages: list[dict[str, Any]] = []

    # (ecosystem, package_name, version) の並びに揃えて、全量→検知の順に重複なく並べる
    deps = [(d.ecosystem, d.package_name, d.version) for d in inventory or ()]
    deps += [(f.ecosystem, f.package_name, f.installed_version) for f in findings]
    for ecosystem, package_name, version in deps:
        key = (ecosystem, package_name, version)
        if key in seen:
            continue
        seen.add(key)
        purl = build_purl(ecosystem, package_name, version)
        packages.append({
            "SPDXID": f"SPDXRef-Package-{len(packages)}",
            "name": package_name,
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl,
            }],
        })

    now = now_utc().strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": repo_full_name,
        "documentNamespace": (
            f"{SPDX_NAMESPACE_BASE}/"
            f"{urllib.parse.quote(repo_full_name, safe='')}/{uuid4()}"
        ),
        "creationInfo": {
            "created": now,
            "creators": ["Tool: cyberattack-info-api-DEPSCAN"],
        },
        "packages": packages,
    }
