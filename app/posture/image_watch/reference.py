"""Docker イメージの参照（`grafana/grafana:13.4.1` のような、名前とタグ）。"""
import re
from dataclasses import dataclass

from app.posture.image_watch.version import ImageVersion

# `${VAR:-既定値}`・`${VAR-既定値}` は既定値に、それ以外の `${VAR...}` は `${VAR}` にそろえる
_ENV_DEFAULT_RE = re.compile(r"\$\{\w+:?-([^}]*)\}")
_ENV_RE = re.compile(r"\$\{(\w+)[^}]*\}")
# Docker Hub の省略できる接頭辞（長いものから外す）
_DOCKER_HUB_PREFIXES = ("docker.io/library/", "docker.io/")
_DEFAULT_TAG = "latest"


@dataclass(frozen=True)
class ImageReference:
    """設定ファイルに書かれたイメージの名前とタグ。"""

    name: str
    tag: str

    @classmethod
    def parse(cls, text: str) -> "ImageReference":
        text = _ENV_RE.sub(r"${\1}", _ENV_DEFAULT_RE.sub(r"\1", text.strip()))
        text = text.partition("@")[0]  # ダイジェスト
        # `:` は、最後の `/` より後ろにあるときだけタグ（前にあるのはレジストリのポート番号）
        head, slash, last = text.rpartition("/")
        base, _, tag = last.partition(":")
        name = f"{head}{slash}{base}"
        for prefix in _DOCKER_HUB_PREFIXES:
            if name.startswith(prefix):
                name = name.removeprefix(prefix)
                break
        return cls(name=name, tag=tag or _DEFAULT_TAG)

    @property
    def version(self) -> ImageVersion | None:
        return ImageVersion.parse(self.tag)

    def __str__(self) -> str:
        return f"{self.name}:{self.tag}"
