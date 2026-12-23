"""compose ファイルから、使っている Docker イメージを読み取る。"""
import re
from dataclasses import dataclass
from typing import Any

import yaml

from app.posture.image_watch.version import ImageVersion

_COMPOSE_NAME_RE = re.compile(r"(?:docker-)?compose(?:[.-][\w.-]+)?\.ya?ml")
# `${VAR:-既定値}`・`${VAR-既定値}` は既定値に、それ以外の `${VAR...}` は `${VAR}` にそろえる
_ENV_DEFAULT_RE = re.compile(r"\$\{\w+:?-([^}]*)\}")
_ENV_RE = re.compile(r"\$\{(\w+)[^}]*\}")
# Docker Hub の省略できる接頭辞（長いものから外す）
_DOCKER_HUB_PREFIXES = ("docker.io/library/", "docker.io/")
_DEFAULT_TAG = "latest"


class ComposeParseError(ValueError):
    """compose ファイルを YAML として読めなかった。"""


class _ComposeLoader(yaml.SafeLoader):
    """`!reset` などの compose 独自のタグを、値なしとして読み飛ばす SafeLoader。"""


_ComposeLoader.add_multi_constructor("", lambda loader, suffix, node: None)


@dataclass(frozen=True)
class ImageReference:
    """`image:` に書かれたイメージの名前とタグ。"""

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


@dataclass(frozen=True)
class ComposeFile:
    """compose ファイル1つ分の、パスと内容。"""

    path: str
    content: str

    @staticmethod
    def is_candidate(path: str) -> bool:
        """ファイル名が compose ファイルのものか（`docker-compose*.yml`・`compose*.yaml` など）。"""
        return _COMPOSE_NAME_RE.fullmatch(path.rpartition("/")[2]) is not None

    def images(self) -> list[ImageReference]:
        """使っているイメージ（重複なし）。`build:` のある、自作のイメージは除く。

        Raises:
            ComposeParseError: YAML として読めない
        """
        document = self._load()
        services = document.get("services") if isinstance(document, dict) else None
        if not isinstance(services, dict):
            return []
        references = [
            ImageReference.parse(service["image"])
            for service in services.values()
            if isinstance(service, dict)
            and "build" not in service
            and isinstance(service.get("image"), str)
        ]
        return list(dict.fromkeys(references))

    def _load(self) -> Any:
        try:
            loader = _ComposeLoader(self.content)
            try:
                return loader.get_single_data()
            finally:
                loader.dispose()
        except (yaml.YAMLError, ValueError, RecursionError) as exc:
            raise ComposeParseError(f"{self.path}: {type(exc).__name__}") from exc
