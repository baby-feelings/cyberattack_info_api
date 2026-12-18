"""OSV が依存パッケージに紐付けられない KEV 勧告の、「要確認の候補」を拾う（Issue #695）。

DEPSCAN は `querybatch` に「パッケージ名・エコシステム・版」を渡して照合する。ところが OSV の
CVE 由来の勧告には、`affected.package` が無く、Git の範囲と `versions` の一覧だけのものがある
（例: vite の CVE-2026-140097。パッケージ付きの GHSA 版が公開されるまでの約2週間、
0 件だった）。この形の勧告は、通常の照合では取りこぼす。

そこで、実際に悪用が確認された KEV の掲載から、次の条件の依存を「候補」として挙げる。
**検知（DependencyFinding）には混ぜない**
（製品名の一致は粗く、Issue 起票・SLA に混ぜると誤検知が増えるため）。

1. KEV の製品名が、依存のパッケージ名と一致する（大文字小文字・`-`/`_`/`.` の違いは無視）
2. まだ検知されていない CVE
3. OSV の勧告にパッケージ情報が無い（あれば、通常の照合が見ており、検知が無いのは影響なしの意味）
4. 勧告に `versions` の一覧があれば、使っている版がその中にある（一覧が無ければ版は不明のまま残す）

役割ごとのクラスに分けている。

- `PackageNameIndex`: 依存の一覧を、正規化したパッケージ名で引く
- `UnpackagedAdvisory`: パッケージ情報の無い勧告（版の一覧を持ち、使用中の版が該当しうるかを答える）
- `OsvAdvisorySource`: OSV から勧告を取得し、`UnpackagedAdvisory` か「対象外・判断不能」かを返す
- `UnmatchedKevFinder`: 上の 3 つを組み合わせて、候補を探す
"""
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from http import HTTPStatus
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.db_utils import now_utc
from app.core.osv_client import fetch_vuln_by_id
from app.depscan.scan.manifests import DepKey
from app.kev.models import Vulnerability

logger = logging.getLogger(__name__)

# 依存の使用箇所: (エコシステム, パッケージ, 版) → [(リポジトリ, マニフェスト)]
DepUsages = dict[DepKey, list[tuple[str, str]]]

# パッケージ名の区切り（正規化で `-` にそろえる）
_NAME_SEPARATORS = re.compile(r"[-_.\s]+")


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


@dataclass(frozen=True)
class UnpackagedAdvisory:
    """パッケージ情報の無い勧告。`versions` は、勧告が挙げる影響の版の一覧（無ければ空）。"""

    versions: tuple[str, ...]

    @property
    def lists_versions(self) -> bool:
        return bool(self.versions)

    def may_affect(self, version: str) -> bool:
        """使っている版が該当しうるか。一覧が無ければ判断できないため、該当しうるとする。"""
        return not self.versions or version in self.versions

    @classmethod
    def from_osv(cls, vuln: dict[str, Any]) -> "UnpackagedAdvisory | None":
        """OSV の勧告から作る。パッケージ付きの影響範囲があれば None（通常の照合の対象）。"""
        versions: list[str] = []
        for affected in vuln.get("affected", []):
            if affected.get("package"):
                return None
            versions.extend(affected.get("versions") or [])
        return cls(versions=tuple(versions))


class OsvAdvisorySource:
    """OSV から勧告を取得する。取得の方法は差し替えられる（テスト・別の取得元）。"""

    def __init__(self, fetch: Callable[[str], dict[str, Any]] = fetch_vuln_by_id) -> None:
        self._fetch = fetch

    def unpackaged(self, cve_id: str) -> UnpackagedAdvisory | None:
        """パッケージ情報の無い勧告を返す。対象外（パッケージ付き）・判断不能（取得失敗）は None。

        OSV にまだ無い（404）CVE は、パッケージ・版では照会できないため、版が不明の勧告として扱う。
        """
        try:
            vuln = self._fetch(cve_id)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == HTTPStatus.NOT_FOUND:
                return UnpackagedAdvisory(versions=())
            logger.warning("Failed to fetch %s for unmatched-KEV check: %s", cve_id, exc)
            return None
        except httpx.HTTPError as exc:
            logger.warning("Failed to fetch %s for unmatched-KEV check: %s", cve_id, exc)
            return None
        return UnpackagedAdvisory.from_osv(vuln)


class PackageNameIndex:
    """依存の一覧を、正規化したパッケージ名で引く（KEV の製品名との突き合わせ用）。"""

    def __init__(self, usages: DepUsages) -> None:
        self._usages = usages
        self._by_name: dict[str, list[DepKey]] = {}
        for key in usages:
            self._by_name.setdefault(self._normalize(key[1]), []).append(key)

    @staticmethod
    def _normalize(name: str) -> str:
        return _NAME_SEPARATORS.sub("-", name).strip("-").lower()

    def find(self, product: str) -> list[DepKey]:
        """製品名に一致する依存（エコシステム・版ごと）。"""
        return self._by_name.get(self._normalize(product), [])

    def repos_of(self, key: DepKey) -> tuple[str, ...]:
        """その依存を使っているリポジトリ（重複なし・昇順）。"""
        return tuple(sorted({repo for repo, _ in self._usages[key]}))


class UnmatchedKevFinder:
    """KEV 掲載の CVE のうち、依存の製品名と一致し、通常の照合で拾えない候補を探す。

    取得に失敗した CVE は候補にしない（判断できないため）。例外は出さない。
    """

    def __init__(
        self,
        db: Session,
        advisories: OsvAdvisorySource | None = None,
        *,
        window_days: int | None = None,
        clock: Callable[[], datetime] = now_utc,
    ) -> None:
        self._db = db
        self._advisories = advisories or OsvAdvisorySource()
        self._window_days = (
            settings.UNMATCHED_KEV_WINDOW_DAYS if window_days is None else window_days
        )
        self._clock = clock

    def find(
        self, usages: DepUsages, detected_cve_ids: set[str],
    ) -> list[UnmatchedKevCandidate]:
        """`detected_cve_ids` は、今回の検知にすでにある CVE（候補にしない）。"""
        if not usages:
            return []
        index = PackageNameIndex(usages)
        candidates: list[UnmatchedKevCandidate] = []
        for kev in self._recent_kev():
            keys = index.find(kev.product)
            if not keys or kev.cve_id in detected_cve_ids:
                continue
            advisory = self._advisories.unpackaged(kev.cve_id)
            if advisory is None:
                continue
            candidates += [
                UnmatchedKevCandidate(
                    cve_id=kev.cve_id, product=kev.product, ecosystem=ecosystem,
                    package_name=package_name, installed_version=version,
                    repos=index.repos_of((ecosystem, package_name, version)),
                    version_listed=True if advisory.lists_versions else None,
                )
                for ecosystem, package_name, version in keys
                if advisory.may_affect(version)
            ]
        return candidates

    def _recent_kev(self) -> list[Vulnerability]:
        cutoff = (self._clock() - timedelta(days=self._window_days)).date()
        return (
            self._db.query(Vulnerability)
            .filter(Vulnerability.date_added >= cutoff)
            .order_by(Vulnerability.cve_id)
            .all()
        )
