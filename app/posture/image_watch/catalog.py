"""監視する製品の対応表。製品を足すときは、`IMAGE_CATALOG` に 1 件足す。"""
from collections.abc import Iterable
from dataclasses import dataclass

from app.posture.image_watch.reference import ImageReference
from app.posture.image_watch.sources import EndOfLifeSource, GitHubReleaseSource, ReleaseSource
from app.posture.image_watch.version import ReleaseLine

# 版を固定したとみなす数字の数。`2.11` は中身が動くタグだが、PostgreSQL の `15.4` は固定された版
_SEMVER_PRECISION = 3
_MAJOR_MINOR_PRECISION = 2


@dataclass(frozen=True)
class ImageProduct:
    """監視する製品（イメージの名前と、リリースの取得元）。"""

    image: str
    source: ReleaseSource
    pinned_precision: int = _SEMVER_PRECISION

    def is_pinned(self, reference: ImageReference) -> bool:
        """タグが、中身の変わらない版まで書かれているか。"""
        version = reference.version
        return version is not None and version.precision >= self.pinned_precision


class ImageCatalog:
    """イメージの名前から、製品を引く。"""

    def __init__(self, products: Iterable[ImageProduct]) -> None:
        self._products = {p.image: p for p in products}

    def find(self, reference: ImageReference) -> ImageProduct | None:
        """監視できる製品を返す。対応表に無い・版が固定されていないイメージは None。"""
        product = self._products.get(reference.name)
        return product if product is not None and product.is_pinned(reference) else None


IMAGE_CATALOG = ImageCatalog((
    ImageProduct("grafana/grafana", GitHubReleaseSource("grafana/grafana")),
    ImageProduct("prom/prometheus", GitHubReleaseSource("prometheus/prometheus")),
    ImageProduct("prom/node-exporter", GitHubReleaseSource("prometheus/node_exporter")),
    ImageProduct("caddy", GitHubReleaseSource("caddyserver/caddy")),
    ImageProduct("ghcr.io/zaproxy/zaproxy", GitHubReleaseSource("zaproxy/zaproxy")),
    ImageProduct("postgres", EndOfLifeSource("postgresql"), _MAJOR_MINOR_PRECISION),
    ImageProduct("python", EndOfLifeSource("python", ReleaseLine.MINOR)),
))
