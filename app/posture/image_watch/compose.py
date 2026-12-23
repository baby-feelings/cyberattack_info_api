"""compose ファイルから、使っている Docker イメージを読み取る。"""
import re
from typing import Any

import yaml

from app.posture.image_watch.image_file import ImageFile, ImageFileError
from app.posture.image_watch.reference import ImageReference

_COMPOSE_NAME_RE = re.compile(r"(?:docker-)?compose(?:[.-][\w.-]+)?\.ya?ml")


class _ComposeLoader(yaml.SafeLoader):
    """`!reset` などの compose 独自のタグを、値なしとして読み飛ばす SafeLoader。"""


_ComposeLoader.add_multi_constructor("", lambda loader, suffix, node: None)


class ComposeFile(ImageFile):
    """compose ファイル（`services` の `image:`）。"""

    @staticmethod
    def is_candidate(path: str) -> bool:
        """ファイル名が compose ファイルのものか（`docker-compose*.yml`・`compose*.yaml` など）。"""
        return _COMPOSE_NAME_RE.fullmatch(path.rpartition("/")[2]) is not None

    def images(self) -> list[ImageReference]:
        """使っているイメージ。`build:` のある、自作のイメージは除く。"""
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
            raise ImageFileError(f"{self.path}: {type(exc).__name__}") from exc
