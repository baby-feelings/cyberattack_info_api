"""検知結果（DEPSCAN・CODESCAN）の永続化の共通の骨格（Template Method）。

`upsert`（重複の除去 → 既存の検索 → 新規挿入 / 再発 / 未解決の更新）と、保持期間を過ぎた解決済み
レコードの削除は、検知の種類によらず同じ手順になる。この手順をここに 1 か所だけ置き、サブクラスは
「どのモデルか」「既存をどう探すか」「未解決のとき何を更新するか」だけを書く。新しい種類の検知を
足すときに、骨格を写さずに済む。

`resolve_stale` は共通化しない。DEPSCAN は「オーナーの接頭辞」、CODESCAN は「1 リポジトリと失敗した
ツール」で、解決済みにする範囲の規則が違うため、無理にまとめると読みにくくなる。
"""
import logging
from abc import ABC, abstractmethod
from datetime import timedelta
from typing import Any, ClassVar, Protocol

from sqlalchemy.orm import Session

from app.core.db_utils import now_utc

logger = logging.getLogger(__name__)


class _Resolvable(Protocol):
    """解決済みの印（`resolved_at`）を持つ ORM モデル（DEPSCAN・CODESCAN の検知）。"""

    resolved_at: Any


class FindingRepository[M: _Resolvable](ABC):
    """検知結果（ORM モデル `M`）の永続化の骨格。"""

    # 対象の ORM モデル（`resolved_at` 列を持つこと）
    model: ClassVar[type[Any]]
    # ログに出す名前（例: "DEPSCAN"）
    label: ClassVar[str]

    def __init__(self, db: Session) -> None:
        self._db = db

    @abstractmethod
    def _retention_days(self) -> int:
        """解決済みのレコードを残す日数（`settings` の該当の設定値を返す）。"""

    @abstractmethod
    def _key_of_record(self, rec: dict[str, Any]) -> tuple[Any, ...]:
        """レコードの Upsert の基準キー（同じバッチ内の重複を除くのに使う）。"""

    @abstractmethod
    def _find_existing(self, rec: dict[str, Any]) -> M | None:
        """基準キーが一致する既存のレコードを返す（無ければ None）。"""

    @abstractmethod
    def _refresh_open(self, existing: M, rec: dict[str, Any]) -> None:
        """既存の未解決レコードのうち、毎回のスキャンで最新にする項目だけを更新する。"""

    def _on_reopen(self, existing: M) -> None:
        """解決済みのレコードが再発したとき、解決フラグの解除に加えて行う処理（既定は何もしない）。

        呼ばれるのは、`rec` の全項目を反映して `resolved_at = None` にした「後」。ここで書いた値は
        上書きされない。
        """
        return None  # 既定は何もしない（必要な検知の種類だけが上書きする）

    def upsert(
        self, records: list[dict[str, Any]],
    ) -> tuple[int, list[dict[str, Any]]]:
        """検知結果を Upsert する。

        Returns:
            (新規挿入件数, 新規挿入されたレコードのスナップショット辞書リスト)
            スナップショットは通知・Issue 起票用（DB セッションクローズ後の
            DetachedInstanceError を避けるため ORM オブジェクトではなく辞書で返す）
        """
        inserted = 0
        new_snapshots: list[dict[str, Any]] = []
        seen_keys: set[tuple[Any, ...]] = set()

        for rec in records:
            key = self._key_of_record(rec)
            if key in seen_keys:
                continue
            seen_keys.add(key)

            existing = self._find_existing(rec)
            if existing is None:
                self._db.add(self.model(**rec))
                inserted += 1
                new_snapshots.append(rec)
            elif existing.resolved_at is not None:
                # 一度解決した後に再発したケース: 解決フラグを解除し、内容を最新にする
                for name, value in rec.items():
                    setattr(existing, name, value)
                existing.resolved_at = None
                self._on_reopen(existing)
            else:
                self._refresh_open(existing, rec)

        self._db.commit()
        return inserted, new_snapshots

    def delete_old_resolved(self) -> int:
        """保持期間を超えて解決済みのままのレコードを削除する。

        `resolved_at` が cutoff より古い（解決済みのまま長期間経過した）レコードのみが対象。
        未解決のレコードは対応が必要な情報のため、経過期間に関わらず削除しない。

        Returns:
            削除件数
        """
        cutoff = now_utc() - timedelta(days=self._retention_days())
        deleted = (
            self._db.query(self.model)
            .filter(
                self.model.resolved_at.is_not(None),
                self.model.resolved_at < cutoff,
            )
            .delete(synchronize_session=False)
        )
        self._db.commit()
        logger.info(
            "%s old resolved records deleted: %d (resolved_at < %s)", self.label, deleted, cutoff,
        )
        return deleted
