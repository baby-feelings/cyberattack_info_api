"""Docker イメージが書かれた設定ファイルの、共通の型。"""
from abc import ABC, abstractmethod
from dataclasses import dataclass

from app.posture.image_watch.reference import ImageReference


class ImageFileError(ValueError):
    """設定ファイルを読み取れなかった。"""


@dataclass(frozen=True)
class ImageFile(ABC):
    """設定ファイル1つ分の、パスと内容。ファイルの種類ごとの違いは、サブクラスが持つ。"""

    path: str
    content: str

    @staticmethod
    @abstractmethod
    def is_candidate(path: str) -> bool:
        """この種類のファイルのパスか（取得するファイルを絞るための判定）。"""

    @abstractmethod
    def images(self) -> list[ImageReference]:
        """使っている外部のイメージ（重複なし）。

        Raises:
            ImageFileError: 内容を読み取れない
        """
