"""探りアクセスの日別集計と、異常（急増・IP の集中）の検出（純粋関数）。"""
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date
from statistics import median

from app.posture.access_probe.classify import LogHit, is_probe_path

# パス別・IP 別に残す上位の件数（件数の合計そのものは、切り捨てない）
TOP_N = 20


@dataclass
class DaySummary:
    """1日分の集計（UTC の日付）。"""

    total: int = 0
    probes: int = 0
    # 探りのパス別・IP 別の件数（上位 TOP_N）。正常なアクセスの IP は、残さない
    paths: dict[str, int] = field(default_factory=dict)
    ips: dict[str, int] = field(default_factory=dict)
    # 探りに 200 を返したもの（実際に中身が見えている可能性。すぐ通知する）
    ok_hits: list[LogHit] = field(default_factory=list)
    # 200 以外の成功・転送（中身が返った可能性を確かめる）
    review_hits: list[LogHit] = field(default_factory=list)


@dataclass(frozen=True)
class Anomaly:
    """日次の異常。kind は spike（急増）か ip_concentration（同一 IP への集中）。"""

    kind: str
    detail: str


def summarize(
    hits: Iterable[LogHit], *, grafana_prefix: str = "grafana",
) -> dict[date, DaySummary]:
    """アクセスを、UTC の日付ごとに集計する。"""
    totals: Counter[date] = Counter()
    probes: Counter[date] = Counter()
    paths: dict[date, Counter[str]] = {}
    ips: dict[date, Counter[str]] = {}
    ok_hits: dict[date, list[LogHit]] = {}
    review_hits: dict[date, list[LogHit]] = {}
    for hit in hits:
        day = hit.ts.date()
        totals[day] += 1
        if not is_probe_path(hit.path):
            continue
        probes[day] += 1
        paths.setdefault(day, Counter())[hit.stored_path] += 1
        ips.setdefault(day, Counter())[hit.ip] += 1
        if hit.is_ok:
            ok_hits.setdefault(day, []).append(hit)
        elif hit.needs_review(grafana_prefix):
            review_hits.setdefault(day, []).append(hit)
    return {
        day: DaySummary(
            total=totals[day],
            probes=probes[day],
            paths=dict(paths.get(day, Counter()).most_common(TOP_N)),
            ips=dict(ips.get(day, Counter()).most_common(TOP_N)),
            ok_hits=ok_hits.get(day, []),
            review_hits=review_hits.get(day, []),
        )
        for day in totals
    }


def detect_anomalies(
    *, today_probes: int, today_top_ip: tuple[str, int] | None, previous_probes: list[int],
    spike_factor: float, spike_min: int, ip_threshold: int,
) -> list[Anomaly]:
    """1日分の探りを、直近の日と比べて、急増・IP の集中を検出する。

    絶対数は、通知しない（探りの大半は、無差別 bot で、それ自体は異常ではない）。
    急増は、直近の中央値の `spike_factor` 倍以上、かつ `spike_min` 件以上のとき。
    """
    alerts: list[Anomaly] = []
    baseline = median(previous_probes) if previous_probes else 0
    if today_probes >= spike_min and today_probes >= spike_factor * max(baseline, 1):
        alerts.append(Anomaly("spike", f"{today_probes} 件（直近の中央値 {baseline:g} 件）"))
    if today_top_ip is not None and today_top_ip[1] >= ip_threshold:
        alerts.append(Anomaly("ip_concentration", today_top_ip[0]))
    return alerts
