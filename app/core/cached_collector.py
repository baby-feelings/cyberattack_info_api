"""求めるのに手間がかかる指標（DB・ログ）を、キャッシュ付きで返す Prometheus のコレクタの骨格。

Prometheus は 30 秒ごとに `/metrics` を読むため、そのたびに DB やログを読むと負荷になる。
指標の求め方（`_build`）だけをサブクラスが決める（Template Method）。
"""
import logging
import threading
import time
from abc import abstractmethod
from collections.abc import Iterable

from prometheus_client.core import GaugeMetricFamily
from prometheus_client.registry import Collector

logger = logging.getLogger(__name__)

# 集計に失敗したとき、再び試すまでの秒数（失敗が続いても、集計元を読み続けないため）
RETRY_AFTER_FAILURE_SECONDS = 300


class CachedCollector(Collector):
    """`_build` の結果を、`ttl_seconds` の間、使い回す。"""

    # 失敗したとき、直前の結果を返し続けるか。False なら空（Grafana では「データなし」）にする
    keep_result_on_failure = True

    def __init__(self, ttl_seconds: float) -> None:
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._families: list[GaugeMetricFamily] = []
        self._next_refresh = 0.0

    @abstractmethod
    def _build(self) -> list[GaugeMetricFamily]:
        """指標を求める。"""

    def invalidate(self) -> None:
        """キャッシュを捨てる。集計元は読まない（次の収集で、求め直す）。"""
        with self._lock:
            self._next_refresh = 0.0

    def describe(self) -> Iterable[GaugeMetricFamily]:
        """何も宣言しない。登録時に `collect()` が呼ばれ、準備の前に集計されるのを防ぐ。"""
        return []

    def collect(self) -> Iterable[GaugeMetricFamily]:
        with self._lock:
            now = time.monotonic()
            if now >= self._next_refresh:
                try:
                    self._families = self._build()
                    self._next_refresh = now + self._ttl
                except Exception as exc:
                    # 集計の失敗で、/metrics 全体（プロセスの CPU・メモリ等）を止めない。
                    # しばらく後に再び試す
                    logger.error("%s failed: %s", type(self).__name__, exc, exc_info=True)
                    if not self.keep_result_on_failure:
                        self._families = []
                    self._next_refresh = now + RETRY_AFTER_FAILURE_SECONDS
            return list(self._families)
