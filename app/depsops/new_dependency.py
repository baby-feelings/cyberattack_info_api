"""Dependabot PR が、新しいパッケージを加えるかの判定（Issue #656）。

悪意あるパッケージは、単体では無害に見える間接依存として、依存の連鎖に紛れ込む。
版の更新だけの PR は自動マージの対象のままにし、「前には無く、後にある」パッケージ名を
含む PR だけを、人の確認に回す。判定は、前後のロックファイルを DEPSCAN と同じパーサーで読む。
"""
from typing import Any

from app.core.github.repo import GitHubRepo
from app.core.manifest_parsers import (
    ManifestParseError,
    find_manifests,
    manifest_kind,
    parse_manifest,
)
from app.depsops.github_client import file_text_at, list_pull_request_files


def _package_keys(filename: str, content: str) -> set[str]:
    """ロックファイルのパッケージ名の集合（`エコシステム/名前`。版は含めない）。"""
    # そのコミットにファイルが無い場合は空文字列になる（壊れているのではない）
    if not content:
        return set()
    return {f"{dep.ecosystem}/{dep.name}" for dep in parse_manifest(filename, content)}


def added_packages(filename: str, before: str, after: str) -> list[str]:
    """前のロックファイルに無く、後に加わったパッケージ（`エコシステム/名前`）を昇順で返す。"""
    return sorted(_package_keys(filename, after) - _package_keys(filename, before))


# パーサーがなく、新規パッケージを見られないロックファイル（既知のもの）。変更を含む PR は、
# 見落として自動マージしないよう、要確認にする（安全側に倒す）。パーサーを足したら、ここから外す
_UNPARSED_LOCKFILES = frozenset({
    "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bun.lock", "bun.lockb",
    "poetry.lock", "Pipfile.lock", "uv.lock", "pdm.lock",
})


def unparsed_lockfiles(paths: list[str]) -> list[str]:
    """PR の変更ファイルのうち、パーサーのない既知のロックファイルを、パスの昇順で返す。"""
    return sorted(p for p in paths if p.rsplit("/", 1)[-1] in _UNPARSED_LOCKFILES)


def _changed_manifests(repo: GitHubRepo, paths: list[str], head_sha: str) -> dict[str, str]:
    """変更されたファイルのうち、DEPSCAN が読むものを `{パス: 形式}` で返す。

    名前だけで決まらない `.txt`（隣の `.in` で判断する pip-compile の出力）があるときだけ、
    ファイルの一覧を取得する。
    """
    kinds = {path: manifest_kind(path.rsplit("/", 1)[-1]) for path in paths}
    if any(kind is None and path.endswith(".txt") for path, kind in kinds.items()):
        found = find_manifests(repo.tree(head_sha, require_complete=True))
        kinds.update({path: found[path] for path in paths if path in found})
    return {path: kind for path, kind in kinds.items() if kind is not None}


def find_added_packages(repo: GitHubRepo, paths: list[str], detail: dict[str, Any]) -> list[str]:
    """PR が加えるパッケージ（`エコシステム/名前`）を、昇順で返す。なければ空リスト。

    PR の前後（base と head）のコミットのロックファイルを比べる。通信の失敗は握りつぶさず送出する
    （呼び出し側は、確認できなかった PR をマージしない。「確認不能」を「新規なし」にしない）。
    """
    base_sha = detail["base"]["sha"]
    head_sha = detail["head"]["sha"]
    added: set[str] = set()
    for path, kind in _changed_manifests(repo, paths, head_sha).items():
        before = file_text_at(repo, path, base_sha)
        after = file_text_at(repo, path, head_sha)
        try:
            added.update(added_packages(kind, before, after))
        except ManifestParseError as exc:
            raise ManifestParseError(f"{path}: {exc}") from exc
    return sorted(added)


def _format_list(items: list[str], limit: int = 5) -> str:
    """理由に載せる一覧。件数が多いときは、先頭の数件と、残りの件数にする。"""
    rest = len(items) - limit
    return ", ".join(items[:limit]) + (f" ほか {rest} 件" if rest > 0 else "")


def new_dependency_reason(repo: GitHubRepo, number: int, detail: dict[str, Any]) -> str | None:
    """PR を人の確認に回す理由（新規パッケージの追加・解析できないロックファイル）。なければ None。

    通信の失敗は送出する（呼び出し側は、その PR をマージしない）。
    """
    paths = list_pull_request_files(repo, number)
    reasons: list[str] = []
    unparsed = unparsed_lockfiles(paths)
    if unparsed:
        reasons.append(
            f"解析できないロックファイルの変更を含む（手動レビュー）: {_format_list(unparsed)}",
        )
    try:
        added = find_added_packages(repo, paths, detail)
    except ManifestParseError as exc:
        reasons.append(f"ロックファイルを解析できない（手動レビュー）: {exc}")
    else:
        if added:
            reasons.append(f"新規パッケージの追加を含む（手動レビュー）: {_format_list(added)}")
    return " / ".join(reasons) or None
