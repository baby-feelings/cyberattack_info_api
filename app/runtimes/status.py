"""使っている言語・実行環境の版の状態を判定する（RUNTIME）。

「使っている版（系列）」と「リリース情報」を突き合わせ、対応が必要かを返す。DB にも HTTP にも
触れない純粋な判定のため、日付を引数で受け取る（テストしやすくするため）。
状態の一覧は `RuntimeState`。
"""
from dataclasses import dataclass
from datetime import date

from app.core.config import settings
from app.runtimes.enums import Runtime, RuntimeState
from app.runtimes.models import RuntimeRelease

# サポート終了まで、この日数以内になったら「期限間近」とする
EOL_SOON_DAYS = 180

# 公開からこの日数が経った系列を、推奨の対象にする。公開直後の系列は、ライブラリの対応が
# 追いつかないことが多く、使っているリポジトリが全て「更新あり」になって警告が多くなるため
RECOMMEND_MIN_AGE_DAYS = 180

# 対応が必要な状態（ダッシュボードの「更新が必要なものだけ」・通知の対象）
NEEDS_ACTION_STATES = frozenset(
    {
        RuntimeState.BELOW_REQUIREMENT, RuntimeState.EOL, RuntimeState.EOL_SOON,
        RuntimeState.UPDATE_AVAILABLE,
    },
)

# 公開の直後の系列などを除き、長期サポート（LTS）の系列だけを推奨するもの
_LTS_ONLY_RUNTIMES = frozenset({Runtime.NODEJS, Runtime.JAVA})


@dataclass(frozen=True)
class RuntimeStatus:
    """使っている版1件の判定結果。"""

    state: RuntimeState
    latest_version: str | None  # 使っている系列の最新版（パッチの更新の目安）
    recommended_cycle: str | None  # 推奨の系列（サポート中で公開から経った最新。Node は LTS のみ）
    recommended_version: str | None  # 推奨の系列の最新版
    eol_date: date | None
    days_to_eol: int | None


def cycle_key(cycle: str) -> tuple[int, ...]:
    """系列を、大小比較できる数のタプルにする（`3.9` < `3.13`、`22` < `24`）。"""
    try:
        return tuple(int(part) for part in cycle.split("."))
    except ValueError:
        return (0,)


def recommended_release(
    runtime: str, releases: list[RuntimeRelease], today: date,
) -> RuntimeRelease | None:
    """推奨の系列を返す。サポート中で、公開から十分に経った系列のうち最新のもの。

    Node.js・Java は LTS のみ。公開から十分に経った系列が無いときは、サポート中の最新を返す。
    """
    candidates = [
        r for r in releases
        if r.runtime == runtime and not r.is_eol and (r.is_lts or runtime not in _LTS_ONLY_RUNTIMES)
    ]
    settled = [
        r for r in candidates
        if r.release_date is None or (today - r.release_date).days >= RECOMMEND_MIN_AGE_DAYS
    ]
    return max(settled or candidates, key=lambda r: cycle_key(r.cycle), default=None)


def _evaluate_target_sdk(cycle: str, *, pinned: bool) -> RuntimeStatus:
    """targetSdk は、サポート期限ではなく、公開の要件（最低の API レベル）で判定する。"""
    required = settings.ANDROID_MIN_TARGET_SDK
    if not pinned:
        state = RuntimeState.REFERENCE
    elif cycle_key(cycle) < (required,):
        state = RuntimeState.BELOW_REQUIREMENT
    else:
        state = RuntimeState.LATEST
    return RuntimeStatus(
        state=state, latest_version=None, recommended_cycle=str(required),
        recommended_version=None, eol_date=None, days_to_eol=None,
    )


def evaluate(
    runtime: str, cycle: str, *, pinned: bool, releases: list[RuntimeRelease], today: date,
) -> RuntimeStatus:
    """使っている版（系列）の状態を判定する。"""
    if runtime == Runtime.ANDROID_TARGET_SDK:
        return _evaluate_target_sdk(cycle, pinned=pinned)
    own = [r for r in releases if r.runtime == runtime]
    used = next((r for r in own if r.cycle == cycle), None)
    recommended = recommended_release(runtime, own, today)

    eol_date = used.eol_date if used else None
    days_to_eol = (eol_date - today).days if eol_date else None

    if not pinned:
        state = RuntimeState.REFERENCE
    elif used is None:
        state = RuntimeState.UNKNOWN
    elif used.is_eol or (days_to_eol is not None and days_to_eol < 0):
        state = RuntimeState.EOL
    elif days_to_eol is not None and days_to_eol <= EOL_SOON_DAYS:
        state = RuntimeState.EOL_SOON
    elif recommended is not None and cycle_key(recommended.cycle) > cycle_key(cycle):
        state = RuntimeState.UPDATE_AVAILABLE
    else:
        state = RuntimeState.LATEST

    return RuntimeStatus(
        state=state,
        latest_version=used.latest_version if used else None,
        recommended_cycle=recommended.cycle if recommended else None,
        recommended_version=recommended.latest_version if recommended else None,
        eol_date=eol_date,
        days_to_eol=days_to_eol,
    )
