"""イメージの判定（製品ごとのリリースの取得を、1 回の実行で 1 度だけにする）。"""
import logging

from app.posture.image_watch.catalog import ImageCatalog, ImageProduct
from app.posture.image_watch.reference import ImageReference
from app.posture.image_watch.releases import Assessment, ImageState, ReleaseHistory
from app.posture.image_watch.sources import ReleaseFetchError

logger = logging.getLogger(__name__)


class ImageAssessor:
    """対応表とリリース情報から、イメージの状態を判定する。

    Attributes:
        failures: 取得に失敗した内容（呼び出し側が、クロールの失敗として記録する）
    """

    def __init__(self, catalog: ImageCatalog, token: str) -> None:
        self._catalog = catalog
        self._token = token
        self._histories: dict[ImageProduct, ReleaseHistory | None] = {}
        self.failures: list[str] = []

    def assess(self, reference: ImageReference) -> Assessment | None:
        """状態を判定する。リリース情報を取得できず、判定できないときは None。"""
        product, version = self._catalog.find(reference), reference.version
        if product is None or version is None:
            return Assessment(ImageState.UNMONITORED)
        history = self._history(product)
        return history.assess(version) if history is not None else None

    def _history(self, product: ImageProduct) -> ReleaseHistory | None:
        if product not in self._histories:
            try:
                self._histories[product] = product.source.fetch(self._token)
            except ReleaseFetchError as exc:
                logger.error("IMAGEWATCH: failed to fetch releases: %s", exc)
                self.failures.append(str(exc))
                self._histories[product] = None
        return self._histories[product]
