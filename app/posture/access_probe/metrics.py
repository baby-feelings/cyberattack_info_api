"""攻撃試行の運用監視メトリクス（直近 24 時間の件数。Grafana 用）。

日別の集計（`scanner.py`）は DB に保存するため、1 日 4 回しか動かせない
（Neon を起こす。Issue #741）。
こちらは**アクセスログだけを読み、DB に触れない**ので、数分ごとに求め直せる。
毎回 24 時間分を数え直すため、API を再起動しても、件数は途切れない。

IP とパスは、値の種類が増え続け、弱点の手がかりにもなるため、指標に出さない
（管理者用の画面で見る）。
"""
from collections import Counter
from collections.abc import Iterable
from datetime import datetime, timedelta
from enum import StrEnum
from http import HTTPStatus
from pathlib import Path

from prometheus_client.core import REGISTRY, GaugeMetricFamily

from app.core.cached_collector import CachedCollector
from app.core.config import settings
from app.core.db_utils import now_utc
from app.posture.access_probe.classify import LogHit, ProbeKind, probe_kind
from app.posture.access_probe.log_reader import read_hits_since

# 数える期間。指標名の `_24h` と合わせる
WINDOW = timedelta(hours=24)
# 結果を使い回す秒数（ログを読み直す間隔）
REFRESH_SECONDS = 300

# Grafana のログインの入口と、失敗を表すステータス（認証の失敗・試行回数の制限）
_GRAFANA_LOGIN = ("POST", "/login")
_LOGIN_REJECTED = {HTTPStatus.UNAUTHORIZED, HTTPStatus.TOO_MANY_REQUESTS}


class Site(StrEnum):
    """アクセスされた公開サイト。"""

    API = "api"
    GRAFANA = "grafana"

    @classmethod
    def of(cls, hit: LogHit) -> "Site":
        """ホスト名から判定する（Grafana は、サブドメインを分けて公開している）。"""
        is_grafana = hit.host.lower().startswith(settings.GRAFANA_HOST_PREFIX.lower())
        return cls.GRAFANA if is_grafana else cls.API


def _is_failed_grafana_login(hit: LogHit) -> bool:
    return (
        (hit.method, hit.path) == _GRAFANA_LOGIN
        and hit.status in _LOGIN_REJECTED
        and Site.of(hit) is Site.GRAFANA
    )


def _to_families(hits: Iterable[LogHit]) -> list[GaugeMetricFamily]:
    """アクセスを数え、指標にする。0 件の組み合わせも出し、グラフを途切れさせない。"""
    probes: Counter[tuple[Site, ProbeKind]] = Counter()
    exposed: Counter[Site] = Counter()
    login_failures = 0
    for hit in hits:
        kind = probe_kind(hit.path)
        if kind is not None:
            site = Site.of(hit)
            probes[site, kind] += 1
            exposed[site] += hit.is_ok
        elif _is_failed_grafana_login(hit):
            login_failures += 1

    probes_family = GaugeMetricFamily(
        "attack_probes_24h", "直近24時間の探りアクセスの件数", labels=["site", "kind"],
    )
    exposed_family = GaugeMetricFamily(
        "attack_probes_exposed_24h",
        "直近24時間に、探りへ 200 を返した件数（0 が正常）", labels=["site"],
    )
    login_family = GaugeMetricFamily(
        "attack_login_failures_24h", "直近24時間のログイン失敗の件数", labels=["site"],
    )
    for site in Site:
        for kind in ProbeKind:
            probes_family.add_metric([site, kind], probes[site, kind])
        exposed_family.add_metric([site], exposed[site])
    login_family.add_metric([Site.GRAFANA], login_failures)
    return [probes_family, exposed_family, login_family]


def build_attack_families(path: Path, now: datetime) -> list[GaugeMetricFamily]:
    """ログから、`now` までの 24 時間の指標を求める。ログが無ければ例外にする。"""
    return _to_families(read_hits_since(path, now - WINDOW))


class AttackMetricsCollector(CachedCollector):
    """攻撃試行の指標を返すコレクタ。"""

    # 古い件数を出し続けると、安全だと誤解するため、失敗したら「データなし」にする
    keep_result_on_failure = False

    def __init__(self, ttl_seconds: float = REFRESH_SECONDS) -> None:
        super().__init__(ttl_seconds)

    def _build(self) -> list[GaugeMetricFamily]:
        return build_attack_families(Path(settings.ACCESS_LOG_PATH), now_utc())


_collector: AttackMetricsCollector | None = None


def register_attack_metrics() -> AttackMetricsCollector:
    """コレクタを Prometheus の既定のレジストリへ登録する（何度呼んでも、1回だけ登録する）。"""
    global _collector
    if _collector is None:
        _collector = AttackMetricsCollector()
        REGISTRY.register(_collector)
    return _collector
