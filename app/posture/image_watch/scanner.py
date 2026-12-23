"""1 リポジトリの設定ファイル（compose・Dockerfile）から、使っているイメージを読み取る。"""
from dataclasses import dataclass

import httpx

from app.core.github.repo import GitHubRepo
from app.core.github.tree_paths import (
    MAX_CONFIG_FILE_SIZE,
    VENDORED_DIR_SEGMENTS,
    is_under_excluded_dir,
)
from app.posture.image_watch.compose import ComposeFile
from app.posture.image_watch.dockerfile import Dockerfile
from app.posture.image_watch.image_file import ImageFile, ImageFileError
from app.posture.image_watch.reference import ImageReference

# 読み取るファイルの種類。増やすときは、`ImageFile` のサブクラスを足す
IMAGE_FILE_TYPES: tuple[type[ImageFile], ...] = (ComposeFile, Dockerfile)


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
                if not is_under_excluded_dir(path, VENDORED_DIR_SEGMENTS)
                for file_type in IMAGE_FILE_TYPES
                if file_type.is_candidate(path)
                for reference in self._read(file_type, path).images()
            ]
        except (httpx.HTTPError, ImageFileError) as exc:
            raise ImageScanError(f"{self._repo.full_name}: {exc}") from exc

    def _read(self, file_type: type[ImageFile], path: str) -> ImageFile:
        content = self._repo.file_content(path)
        if len(content) > MAX_CONFIG_FILE_SIZE:
            raise ImageFileError(f"{path}: too large ({len(content)})")
        return file_type(path, content)
