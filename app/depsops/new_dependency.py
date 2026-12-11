"""Dependabot PR が、新しいパッケージを加えるかの判定（Issue #656）。

悪意あるパッケージは、単体では無害に見える間接依存として、依存の連鎖に紛れ込む。
版の更新だけの PR は自動マージの対象のままにし、「前には無く、後にある」パッケージ名を
含む PR だけを、人の確認に回す。判定は、前後のロックファイルを DEPSCAN と同じパーサーで読む。
"""
from typing import Any

from app.core.github.repo import GitHubRepo
from app.core.manifest_parsers import LOCKFILE_FILENAMES, parse_manifest
from app.depsops.github_client import file_text_at, list_pull_request_files


def _package_keys(filename: str, content: str) -> set[str]:
    """ロックファイルのパッケージ名の集合（`エコシステム/名前`。版は含めない）。"""
    return {f"{dep.ecosystem}/{dep.name}" for dep in parse_manifest(filename, content)}


def added_packages(filename: str, before: str, after: str) -> list[str]:
    """前のロックファイルに無く、後に加わったパッケージ（`エコシステム/名前`）を昇順で返す。"""
    return sorted(_package_keys(filename, after) - _package_keys(filename, before))


def find_added_packages(repo: GitHubRepo, number: int, detail: dict[str, Any]) -> list[str]:
    """PR が加えるパッケージ（`エコシステム/名前`）を、昇順で返す。なければ空リスト。

    PR の前後（base と head）のコミットのロックファイルを比べる。通信の失敗は握りつぶさず送出する
    （呼び出し側は、確認できなかった PR をマージしない。「確認不能」を「新規なし」にしない）。
    """
    base_sha = detail["base"]["sha"]
    head_sha = detail["head"]["sha"]
    added: set[str] = set()
    for path in list_pull_request_files(repo, number):
        filename = path.rsplit("/", 1)[-1]
        if filename not in LOCKFILE_FILENAMES:
            continue
        added.update(added_packages(
            filename,
            file_text_at(repo, path, base_sha),
            file_text_at(repo, path, head_sha),
        ))
    return sorted(added)


def format_added_reason(added: list[str], limit: int = 5) -> str:
    """要確認の理由の文言。件数が多いときは、先頭の数件と、残りの件数にする。"""
    shown = ", ".join(added[:limit])
    rest = len(added) - limit
    suffix = f" ほか {rest} 件" if rest > 0 else ""
    return f"新規パッケージの追加を含む（手動レビュー）: {shown}{suffix}"
