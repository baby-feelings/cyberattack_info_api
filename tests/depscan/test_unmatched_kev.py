"""app.depscan.scan.unmatched_kev（OSV が依存に紐付けられない KEV 勧告の候補）のテスト。

Issue #695。

OSV の CVE 由来の勧告には、`affected.package` が無く、Git の範囲と `versions` の一覧だけのものがある
（例: vite の CVE-2026-140097。パッケージ付きの GHSA 版が公開されるまでの約2週間、
パッケージ・版での照会 `querybatch` は 0 件を返した）。この取りこぼしを、KEV の製品名と依存の
突き合わせで「要確認の候補」として拾う。検知（DependencyFinding）には混ぜない。
"""
import os
from datetime import UTC, datetime, timedelta

import httpx

os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")
os.environ.setdefault("API_KEY", "test-api-key-for-pytest")
os.environ.setdefault("ENVIRONMENT", "development")

from app.core.config import settings  # noqa: E402
from app.depscan.scan.unmatched_kev import (  # noqa: E402
    OsvAdvisorySource,
    PackageNameIndex,
    UnmatchedKevCandidate,
    UnmatchedKevFinder,
    UnpackagedAdvisory,
)
from app.kev.models import Vulnerability  # noqa: E402

NOW = datetime(2026, 12, 18, 0, 0, tzinfo=UTC)
CVE = "CVE-2026-140097"


def _kev(db, *, cve=CVE, product="Vite", days_ago=7):
    db.add(Vulnerability(
        cve_id=cve, vendor_project=product, product=product, vulnerability_name="n",
        description="d", required_action=None, date_added=(NOW - timedelta(days=days_ago)).date(),
    ))
    db.commit()


def _record(versions=None, package=None):
    """OSV のレコード。package=None は「パッケージ情報なし」の勧告。"""
    affected = {"ranges": [{"type": "GIT", "repo": "https://github.com/vitejs/vite", "events": []}]}
    if versions is not None:
        affected["versions"] = versions
    if package is not None:
        affected["package"] = {"ecosystem": "npm", "name": package}
    return {"id": CVE, "affected": [affected]}


def _inventory(*items):
    """[(ecosystem, package, version, [repo...])] → DEPSCAN の dep_to_repos 形式。"""
    return {(e, p, v): [(r, "package-lock.json") for r in repos] for e, p, v, repos in items}


def _run(db, inventory, record, *, detected=frozenset(), window_days=None):
    calls = []

    def fetch(osv_id):
        calls.append(osv_id)
        if isinstance(record, Exception):
            raise record
        return record

    finder = UnmatchedKevFinder(
        db, OsvAdvisorySource(fetch), window_days=window_days, clock=lambda: NOW,
    )
    return finder.find(inventory, set(detected)), calls


def _status_error(code):
    req = httpx.Request("GET", "https://api.osv.dev/v1/vulns/x")
    return httpx.HTTPStatusError("e", request=req, response=httpx.Response(code, request=req))


class TestCandidates:
    def test_package_less_advisory_whose_version_list_has_the_installed_version(self, db_session):
        _kev(db_session)
        inv = _inventory(("npm", "vite", "8.3.4", ["u/portfolio"]))

        result, _ = _run(db_session, inv, _record(versions=["8.3.3", "8.3.4"]))

        assert result == [UnmatchedKevCandidate(
            cve_id=CVE, product="Vite", ecosystem="npm", package_name="vite",
            installed_version="8.3.4", repos=("u/portfolio",), version_listed=True,
        )]

    def test_installed_version_outside_the_version_list_is_not_a_candidate(self, db_session):
        _kev(db_session)
        inv = _inventory(("npm", "vite", "8.3.7", ["u/portfolio"]))

        result, _ = _run(db_session, inv, _record(versions=["8.3.3", "8.3.4"]))

        assert result == []

    def test_no_version_list_means_a_candidate_with_unknown_version_match(self, db_session):
        _kev(db_session)
        inv = _inventory(("npm", "vite", "8.3.4", ["u/a"]))

        result, _ = _run(db_session, inv, _record(versions=None))

        assert [c.version_listed for c in result] == [None]

    def test_advisory_missing_in_osv_is_a_candidate(self, db_session):
        # OSV にまだ無い（404）KEV 掲載の CVE。パッケージ・版では照会できない
        _kev(db_session)
        inv = _inventory(("npm", "vite", "8.3.4", ["u/a"]))

        result, _ = _run(db_session, inv, _status_error(404))

        assert [c.version_listed for c in result] == [None]

    def test_advisory_with_package_info_is_left_to_the_normal_scan(self, db_session):
        # パッケージ付きの勧告は querybatch が照会できる。検知が無いのは「影響なし」
        _kev(db_session)
        inv = _inventory(("npm", "vite", "8.3.4", ["u/a"]))

        result, _ = _run(db_session, inv, _record(versions=["8.3.4"], package="vite"))

        assert result == []

    def test_already_detected_cve_is_skipped_without_calling_osv(self, db_session):
        _kev(db_session)
        inv = _inventory(("npm", "vite", "8.3.4", ["u/a"]))

        result, calls = _run(db_session, inv, _record(versions=["8.3.4"]), detected={CVE})

        assert result == [] and calls == []


class TestScope:
    def test_old_kev_entries_are_ignored(self, db_session):
        _kev(db_session, days_ago=200)
        inv = _inventory(("npm", "vite", "8.3.4", ["u/a"]))

        result, calls = _run(db_session, inv, _record(versions=["8.3.4"]))

        assert result == [] and calls == []

    def test_product_with_no_matching_package_does_not_call_osv(self, db_session):
        _kev(db_session, product="Windows")
        inv = _inventory(("npm", "vite", "8.3.4", ["u/a"]))

        result, calls = _run(db_session, inv, _record(versions=["8.3.4"]))

        assert result == [] and calls == []

    def test_package_names_are_compared_ignoring_case_and_separators(self, db_session):
        _kev(db_session, product="Some_Package")
        inv = _inventory(("PyPI", "some-package", "1.0", ["u/a"]))

        result, _ = _run(db_session, inv, _record(versions=["1.0"]))

        assert [c.package_name for c in result] == ["some-package"]

    def test_repos_using_the_same_version_are_merged(self, db_session):
        _kev(db_session)
        inv = _inventory(("npm", "vite", "8.3.4", ["u/b", "u/a", "u/a"]))

        result, _ = _run(db_session, inv, _record(versions=["8.3.4"]))

        assert result[0].repos == ("u/a", "u/b")

    def test_each_cve_is_fetched_once(self, db_session):
        _kev(db_session)
        inv = _inventory(
            ("npm", "vite", "8.3.4", ["u/a"]), ("npm", "vite", "8.3.3", ["u/b"]),
        )

        result, calls = _run(db_session, inv, _record(versions=["8.3.3", "8.3.4"]))

        assert len(result) == 2 and calls == [CVE]


class TestFailureIsSoft:
    def test_a_server_error_skips_the_cve_without_raising(self, db_session):
        # 取得に失敗した CVE は判断できない。候補にも出さず、スキャン全体も止めない
        _kev(db_session)
        inv = _inventory(("npm", "vite", "8.3.4", ["u/a"]))

        result, _ = _run(db_session, inv, _status_error(500))

        assert result == []

    def test_a_network_error_skips_the_cve_without_raising(self, db_session):
        _kev(db_session)
        inv = _inventory(("npm", "vite", "8.3.4", ["u/a"]))

        result, _ = _run(db_session, inv, httpx.ConnectError("down"))

        assert result == []

    def test_empty_inventory_gives_no_candidates(self, db_session):
        _kev(db_session)

        result, calls = _run(db_session, {}, _record(versions=["8.3.4"]))

        assert result == [] and calls == []


class TestWindowIsConfigurable:
    def test_default_comes_from_settings(self, db_session):
        # 範囲の既定値は設定から読む（コードに数字を埋め込まない）
        _kev(db_session, days_ago=settings.UNMATCHED_KEV_WINDOW_DAYS - 1)
        inv = _inventory(("npm", "vite", "8.3.4", ["u/a"]))

        result, _ = _run(db_session, inv, _record(versions=["8.3.4"]))

        assert len(result) == 1

    def test_explicit_window_overrides_the_setting(self, db_session):
        _kev(db_session, days_ago=10)
        inv = _inventory(("npm", "vite", "8.3.4", ["u/a"]))

        result, calls = _run(db_session, inv, _record(versions=["8.3.4"]), window_days=5)

        assert result == [] and calls == []


class TestUnpackagedAdvisory:
    def test_empty_version_list_means_version_unknown_but_possible(self):
        advisory = UnpackagedAdvisory(versions=())
        assert advisory.may_affect("1.0") is True
        assert advisory.lists_versions is False

    def test_version_list_decides(self):
        advisory = UnpackagedAdvisory(versions=("1.0",))
        assert advisory.may_affect("1.0") is True
        assert advisory.may_affect("2.0") is False
        assert advisory.lists_versions is True


class TestPackageNameIndex:
    def test_lookup_ignores_case_and_separators(self):
        index = PackageNameIndex(_inventory(("PyPI", "some-package", "1.0", ["u/a"])))
        assert index.find("Some_Package") == [("PyPI", "some-package", "1.0")]
        assert index.find("other") == []

    def test_repos_are_sorted_and_unique(self):
        key = ("npm", "vite", "1")
        index = PackageNameIndex(_inventory(("npm", "vite", "1", ["u/b", "u/a", "u/a"])))
        assert index.repos_of(key) == ("u/a", "u/b")


class TestOsvAdvisorySource:
    def test_package_less_record_gives_its_versions(self):
        source = OsvAdvisorySource(lambda _id: _record(versions=["1", "2"]))
        assert source.unpackaged(CVE) == UnpackagedAdvisory(versions=("1", "2"))

    def test_packaged_record_is_not_unpackaged(self):
        source = OsvAdvisorySource(lambda _id: _record(versions=["1"], package="vite"))
        assert source.unpackaged(CVE) is None

    def test_not_found_is_an_advisory_with_unknown_versions(self):
        def fetch(_id):
            raise _status_error(404)

        assert OsvAdvisorySource(fetch).unpackaged(CVE) == UnpackagedAdvisory(versions=())

    def test_other_failures_are_undecidable(self):
        def fetch(_id):
            raise _status_error(503)

        assert OsvAdvisorySource(fetch).unpackaged(CVE) is None
