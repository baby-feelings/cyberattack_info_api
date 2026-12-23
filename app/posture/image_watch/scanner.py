"""1 リポジトリの compose ファイルから、使っているイメージを読み取る。"""
from dataclasses import dataclass

import httpx

from app.core.github.repo import GitHubRepo
from app.core.github.tree_paths import VENDORED_DIR_SEGMENTS, is_under_excluded_dir
from app.posture.image_watch.compose import ComposeFile, ComposeParseError, ImageReference

# 1ファイルあたりの上限（文字数）。compose ファイルとして大きすぎるものは解析しない
_MAX_FILE_SIZE = 300_000


class ImageScanError(Exception):
    """リポジトリのファイルを、すべては読めなかった。"""


@dataclass(frozen=True)
class DetectedImage:
    """検出したイメージと、書かれていたファイル。"""

    source_path: str
    reference: ImageReference


class RepoImageScanner:
    """リポジトリ 1 つ分の読み取り。"""

    def __init__(self, repo: GitHubRepo, default_branch: str) -> None:
        self._repo = repo
        self._branch = default_branch

    def scan(self) -> list[DetectedImage]:
        """使っているイメージの一覧（無ければ空）。

        Raises:
            ImageScanError: 1 つでも読めないファイルがある。一部だけの結果で置き換えると、
                読めなかった分が「使っていない」ことになるため、全体を失敗にする
        """
        try:
            return [
                DetectedImage(path, reference)
                for path in self._repo.tree(self._branch)
                if ComposeFile.is_candidate(path)
                and not is_under_excluded_dir(path, VENDORED_DIR_SEGMENTS)
                for reference in self._read(path).images()
            ]
        except (httpx.HTTPError, ComposeParseError) as exc:
            raise ImageScanError(f"{self._repo.full_name}: {exc}") from exc

    def _read(self, path: str) -> ComposeFile:
        content = self._repo.file_content(path)
        if len(content) > _MAX_FILE_SIZE:
            raise ComposeParseError(f"{path}: too large ({len(content)})")
        return ComposeFile(path, content)
