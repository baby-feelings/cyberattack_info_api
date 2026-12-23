"""Dockerfile から、ベースにしている Docker イメージを読み取る。"""
import re

from app.core.github.tree_paths import is_dockerfile
from app.posture.image_watch.image_file import ImageFile
from app.posture.image_watch.reference import ImageReference

# 行末の `\` で続く行（続きの行の先頭にある FROM を、命令と取り違えないよう、先に1行につなぐ）
_CONTINUATION_RE = re.compile(r"\\[ \t]*\r?\n")
# `FROM [--platform=...] <イメージ> [AS <ステージ名>]`
_FROM_RE = re.compile(
    r"^[ \t]*FROM[ \t]+(?:--\S+[ \t]+)*(?P<image>[^\s-]\S*)(?:[ \t]+AS[ \t]+(?P<stage>\S+))?",
    re.IGNORECASE | re.MULTILINE,
)
# 中身のない、予約された名前（外部のイメージではない）
_EMPTY_BASE = "scratch"


class Dockerfile(ImageFile):
    """Dockerfile（`FROM` のベースイメージ）。

    `ARG` で渡される版は、ビルドのときに変えられるため推測しない（版の読めないイメージとして返す）。
    """

    @staticmethod
    def is_candidate(path: str) -> bool:
        return is_dockerfile(path)

    def images(self) -> list[ImageReference]:
        """ベースイメージ。前の行で定義したステージの参照と `scratch` は除く。"""
        local_names = {_EMPTY_BASE}  # ステージ名は大文字・小文字を区別しない
        references = []
        for match in _FROM_RE.finditer(_CONTINUATION_RE.sub(" ", self.content)):
            if match["image"].lower() not in local_names:
                references.append(ImageReference.parse(match["image"]))
            if match["stage"]:
                local_names.add(match["stage"].lower())
        return list(dict.fromkeys(references))
