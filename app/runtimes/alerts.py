"""言語・実行環境のバージョンの通知の判定と、送信済みの記録（RUNTIME）。

毎日の実行（`crawler`）の終わりに呼ばれ、**変化があったときだけ**、管理者の Slack に知らせる。
毎日同じ内容を送ると、見なくなるため。通知は、言語・系列ごとの、次の種類。

- `new_release`: 新しい系列が公開された（公開から `NEW_RELEASE_WINDOW_DAYS` 日以内）
- `eol_soon`: 使っている系列のサポート終了が、`EOL_SOON_DAYS` 日以内になった
- `eol`: 使っている系列のサポートが終了した
- `below_requirement`: targetSdk が、公開の要件に満たない

`eol_soon`・`eol` は、運用中のアプリが、版を固定して使っているものだけが対象（下限の指定は、
実際に動いている版とは限らないため）。`new_release` は、その言語を使うアプリがあるときだけ。

送った通知は `runtime_alerts` に記録し、同じ通知を二重に送らない。**最初の実行は、既存の状況を
記録するだけで、通知しない**（導入した日に、これまでの全ての系列の通知が、一度に届かないため）。
"""
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.core.db_utils import now_utc
from app.runtimes.browse import list_runtimes
from app.runtimes.enums import Runtime, RuntimeAlertKind, RuntimeState, runtime_label
from app.runtimes.filters import RuntimeFilter
from app.runtimes.models import RuntimeAlert, RuntimeRelease
from app.runtimes.notifier import notify_runtime_alerts
from app.runtimes.status import recommended_release

logger = logging.getLogger(__name__)

# 公開から、この日数以内の系列を「新しい版」として通知する（古い系列が、後から取得元に
# 載っても、新しい版として通知しないため）
NEW_RELEASE_WINDOW_DAYS = 90

# 最初の実行（既存の状況を記録だけして、通知しなかった）の印となる記録のキー
INITIALIZED_KEY = "initialized"

# (言語, 系列) と、そのリリース情報
RuntimeCycle = tuple[str, str]
Releases = dict[RuntimeCycle, RuntimeRelease]

# 使っている版の状態のうち、サポート期限の通知にするもの
_SUPPORT_ALERTS = {
    RuntimeState.EOL: RuntimeAlertKind.EOL,
    RuntimeState.EOL_SOON: RuntimeAlertKind.EOL_SOON,
}


@dataclass(frozen=True)
class RuntimeAlertItem:
    """通知1件（言語・系列ごとの出来事）。"""

    kind: RuntimeAlertKind
    runtime: str
    cycle: str
    latest_version: str
    eol_date: date | None
    days_to_eol: int | None
    repos: tuple[str, ...]  # 使っている（運用中の）アプリ
    # 新しい系列の通知で、いまの推奨の系列（公開直後の系列は、推奨にならないため、併記する）
    recommended_cycle: str | None = None

    @property
    def key(self) -> str:
        """送信済みかを見分けるキー（例: `eol_soon:python:3.11`）。

        要件に満たない通知は、必要な値も含める（要件が上がったら、もう一度知らせる）。
        """
        key = f"{self.kind}:{self.runtime}:{self.cycle}"
        if self.kind == RuntimeAlertKind.BELOW_REQUIREMENT:
            key = f"{key}:{self.recommended_cycle}"
        return key

    def as_dict(self) -> dict[str, Any]:
        """通知の本文を作る側（`core.notifications`）へ渡す辞書。core は、この型を知らない。"""
        return {
            "kind": self.kind,
            "runtime_label": runtime_label(self.runtime),
            "cycle": self.cycle,
            "latest_version": self.latest_version,
            "eol_date": self.eol_date.isoformat() if self.eol_date else None,
            "days_to_eol": self.days_to_eol,
            "repos": list(self.repos),
            "recommended_cycle": self.recommended_cycle,
        }


@dataclass
class _Usage:
    """運用中のアプリが使っている、言語・実行環境。"""

    # 言語 → 使っているアプリ
    repos_by_runtime: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    # 版を固定して使っている (言語, 系列) → アプリ・状態（下限の指定は、含めない）
    pinned_repos: dict[RuntimeCycle, set[str]] = field(default_factory=lambda: defaultdict(set))
    states: dict[RuntimeCycle, RuntimeState] = field(default_factory=dict)

    @classmethod
    def load(cls, db: Session, today: date) -> "_Usage":
        usage = cls()
        for row, status in list_runtimes(db, RuntimeFilter(operating="active"), today=today):
            usage.repos_by_runtime[row.runtime].add(row.repo_full_name)
            if row.pinned:
                usage.pinned_repos[(row.runtime, row.cycle)].add(row.repo_full_name)
                usage.states[(row.runtime, row.cycle)] = status.state
        return usage


def _support_alerts(usage: _Usage, releases: Releases, today: date) -> list[RuntimeAlertItem]:
    """使っている系列の、サポート終了・サポート終了が近い。"""
    alerts = []
    for (runtime, cycle), repos in usage.pinned_repos.items():
        kind = _SUPPORT_ALERTS.get(usage.states[(runtime, cycle)])
        release = releases.get((runtime, cycle))
        if kind is None or release is None:
            continue
        alerts.append(RuntimeAlertItem(
            kind=kind, runtime=runtime, cycle=cycle, latest_version=release.latest_version,
            eol_date=release.eol_date,
            days_to_eol=(release.eol_date - today).days if release.eol_date else None,
            repos=tuple(sorted(repos)),
        ))
    return alerts


def _requirement_alerts(usage: _Usage) -> list[RuntimeAlertItem]:
    """targetSdk が、公開の要件に満たない。"""
    return [
        RuntimeAlertItem(
            kind=RuntimeAlertKind.BELOW_REQUIREMENT, runtime=runtime, cycle=cycle,
            latest_version="", eol_date=None, days_to_eol=None, repos=tuple(sorted(repos)),
            recommended_cycle=str(settings.ANDROID_MIN_TARGET_SDK),
        )
        for (runtime, cycle), repos in usage.pinned_repos.items()
        if runtime == Runtime.ANDROID_TARGET_SDK
        and usage.states[(runtime, cycle)] == RuntimeState.BELOW_REQUIREMENT
    ]


def _new_release_alerts(
    usage: _Usage, releases: Releases, today: date,
) -> list[RuntimeAlertItem]:
    """新しい系列の公開（その言語を使うアプリがあるときだけ）。"""
    window_start = today - timedelta(days=NEW_RELEASE_WINDOW_DAYS)
    alerts = []
    for (runtime, cycle), release in releases.items():
        # defaultdict の添字は、参照しただけで空の集合を作るため、`in` で確かめてから読む
        if runtime not in usage.repos_by_runtime or release.is_eol:
            continue
        if release.release_date is None or release.release_date < window_start:
            continue
        recommended = recommended_release(runtime, list(releases.values()), today)
        alerts.append(RuntimeAlertItem(
            kind=RuntimeAlertKind.NEW_RELEASE, runtime=runtime, cycle=cycle,
            latest_version=release.latest_version, eol_date=release.eol_date,
            days_to_eol=None, repos=tuple(sorted(usage.repos_by_runtime[runtime])),
            # 通知した系列自身が推奨なら、併記しない
            recommended_cycle=(
                recommended.cycle if recommended and recommended.cycle != cycle else None
            ),
        ))
    return alerts


def find_alerts(db: Session, today: date) -> list[RuntimeAlertItem]:
    """いま通知の対象になりうる出来事を、全て求める（送信済みかは、ここでは見ない）。"""
    releases = {(r.runtime, r.cycle): r for r in db.query(RuntimeRelease).all()}
    usage = _Usage.load(db, today)
    alerts = [
        *_requirement_alerts(usage),
        *_support_alerts(usage, releases, today),
        *_new_release_alerts(usage, releases, today),
    ]
    return sorted(alerts, key=lambda a: (a.kind, a.runtime, a.cycle))


def _sent_keys(db: Session) -> set[str]:
    return {row.alert_key for row in db.query(RuntimeAlert).all()}


def _record(db: Session, keys: list[str]) -> None:
    for key in keys:
        db.add(RuntimeAlert(alert_key=key))
    db.commit()


def send_runtime_alerts(today: date | None = None) -> int:
    """通知すべき出来事を送り、送ったものを記録する。送った件数を返す。

    - 最初の実行は、既存の状況を記録するだけで、通知しない（0 を返す）
    - 送信に失敗したものは、記録しない（翌日の実行で、もう一度送る）
    """
    today = today or now_utc().date()
    with SessionLocal() as db:
        alerts = find_alerts(db, today)
        sent = _sent_keys(db)

        if INITIALIZED_KEY not in sent:
            _record(db, [INITIALIZED_KEY, *(a.key for a in alerts)])
            logger.info(
                "RUNTIME alerts: initialized with %d existing alerts (not sent)", len(alerts),
            )
            return 0

        unsent = [a for a in alerts if a.key not in sent]
        if not unsent:
            return 0
        if not notify_runtime_alerts([a.as_dict() for a in unsent]):
            logger.warning("RUNTIME alerts: failed to send %d alerts, will retry", len(unsent))
            return 0
        _record(db, [a.key for a in unsent])
        logger.info("RUNTIME alerts: sent %d alerts", len(unsent))
        return len(unsent)
