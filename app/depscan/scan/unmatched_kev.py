"""OSV が依存パッケージに紐付けられない KEV 勧告の、「要確認の候補」を拾う（Issue #695）。

DEPSCAN は `querybatch` に「パッケージ名・エコシステム・版」を渡して照合する。ところが OSV の
CVE 由来の勧告には、`affected.package` が無く、Git の範囲と `versions` の一覧だけのものがある
（例: vite の CVE-2026-140097。パッケージ付きの GHSA 版が公開されるまでの約2週間、
0 件だった）。
この形の勧告は、通常の照合では取りこぼす。

そこで、実際に悪用が確認された KEV の掲載から、次の条件の依存を「候補」として挙げる。
**検知（DependencyFinding）には混ぜない**
（製品名の一致は粗く、Issue 起票・SLA に混ぜると誤検知が増えるため）。

1. KEV の製品名が、依存のパッケージ名と一致する（大文字小文字・`-`/`_`/`.` の違いは無視）
2. まだ検知されていない CVE
3. OSV の勧告にパッケージ情報が無い（あれば、通常の照合が見ており、検知が無いのは影響なしの意味）
4. 勧告に `versions` の一覧があれば、使っている版がその中にある（一覧が無ければ版は不明のまま残す）
"""
import logging
import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.core.db_utils import now_utc
from app.core.osv_client import fetch_vuln_by_id
from app.depscan.scan.manifests import DepKey
from app.kev.models import Vulnerability

logger = logging.getLogger(__name__)

# 対象にする KEV の掲載日の範囲（日）。古い掲載は、通常の照合に反映済みのはず
KEV_WINDOW_DAYS = 90


@dataclass(frozen=True)
class UnmatchedKevCandidate:
    """KEV 掲載の CVE で、依存との照合ができていない候補（要確認）。"""

    cve_id: str
    product: str
    ecosystem: str
    package_name: str
    installed_version: str
    repos: tuple[str, ...]
    # True: 勧告の `versions` の一覧に、使っている版がある。None: 一覧が無く、版は不明
    version_listed: bool | None


def _normalize(name: str) -> str:
    """製品名とパッケージ名を突き合わせるための正規化（大文字小文字・区切りの違いを無視）。"""
    return re.sub(r"[-_.\s]+", "-", name).strip("-").lower()


def _unpackaged_versions(vuln: dict[str, Any]) -> list[str] | None:
    """パッケージ情報の無い `affected` の `versions` を集める。

    戻り値: None=パッケージ付きの影響範囲がある（通常の照合の対象）、空リスト=一覧なし。
    """
    versions: list[str] = []
    for affected in vuln.get("affected", []):
        if affected.get("package"):
            return None
        versions.extend(affected.get("versions") or [])
    return versions


def _fetch_unpackaged_versions(
    cve_id: str, fetch_vuln: Any,
) -> tuple[bool, list[str]]:
    """(候補になりうるか, versions の一覧)。判断できない失敗は (False, [])。"""
    try:
        vuln = fetch_vuln(cve_id)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            return True, []  # OSV にまだ無い（パッケージ・版では照会できない）
        logger.warning("Failed to fetch %s for unmatched-KEV check: %s", cve_id, exc)
        return False, []
    except httpx.HTTPError as exc:
        logger.warning("Failed to fetch %s for unmatched-KEV check: %s", cve_id, exc)
        return False, []
    versions = _unpackaged_versions(vuln)
    if versions is None:
        return False, []
    return True, versions


def find_unmatched_kev_candidates(
    db: Session,
    dep_to_repos: dict[DepKey, list[tuple[str, str]]],
    detected_cve_ids: set[str],
    *,
    now: datetime | None = None,
    window_days: int = KEV_WINDOW_DAYS,
    fetch_vuln: Any = fetch_vuln_by_id,
) -> list[UnmatchedKevCandidate]:
    """KEV 掲載の CVE のうち、依存の製品名と一致し、通常の照合で拾えない候補を返す。

    Args:
        dep_to_repos: DEPSCAN が収集した依存。
            (エコシステム, パッケージ, 版) → [(リポジトリ, マニフェスト)]
        detected_cve_ids: 今回の検知（DependencyFinding）にすでにある CVE ID（候補にしない）
        fetch_vuln: OSV の勧告の取得（テストで差し替える）

    取得に失敗した CVE は候補にしない（判断できないため）。例外は出さない。
    """
    if not dep_to_repos:
        return []
    cutoff: date = ((now or now_utc()) - timedelta(days=window_days)).date()
    kev_rows = (
        db.query(Vulnerability)
        .filter(Vulnerability.date_added >= cutoff)
        .order_by(Vulnerability.cve_id)
        .all()
    )

    by_name: dict[str, list[DepKey]] = {}
    for key in dep_to_repos:
        by_name.setdefault(_normalize(key[1]), []).append(key)

    candidates: list[UnmatchedKevCandidate] = []
    for kev in kev_rows:
        keys = by_name.get(_normalize(kev.product), [])
        if not keys or kev.cve_id in detected_cve_ids:
            continue
        eligible, versions = _fetch_unpackaged_versions(kev.cve_id, fetch_vuln)
        if not eligible:
            continue
        for ecosystem, package_name, version in keys:
            if versions and version not in versions:
                continue  # 一覧があり、使っている版は含まれない（影響なし）
            usages = dep_to_repos[(ecosystem, package_name, version)]
            repos = sorted({repo for repo, _ in usages})
            candidates.append(UnmatchedKevCandidate(
                cve_id=kev.cve_id, product=kev.product, ecosystem=ecosystem,
                package_name=package_name, installed_version=version, repos=tuple(repos),
                version_listed=True if versions else None,
            ))
    return candidates
