"""言語・実行環境の監視（RUNTIME）の値の一覧（値は、DB・API に使う文字列）。"""
from enum import StrEnum


class Runtime(StrEnum):
    """監視する言語・実行環境（値は、DB・API で共通に使う識別子）。"""

    PYTHON = "python"
    NODEJS = "nodejs"
    FLUTTER = "flutter"
    DART = "dart"

    @property
    def label(self) -> str:
        """画面・通知に出す名前。"""
        return _RUNTIME_LABELS[self]


_RUNTIME_LABELS = {
    Runtime.PYTHON: "Python",
    Runtime.NODEJS: "Node.js",
    Runtime.FLUTTER: "Flutter",
    Runtime.DART: "Dart",
}


def runtime_label(value: str) -> str:
    """識別子の表示名。一覧に無い値は、そのまま返す。"""
    return Runtime(value).label if value in tuple(Runtime) else value


class RuntimeState(StrEnum):
    """使っている版の状態。定義順が、対応が急ぐ順（一覧の並び順の基準）。"""

    EOL = "eol"  # サポートが終了している（セキュリティ修正が提供されない）
    EOL_SOON = "eol_soon"  # サポート終了が近い（`status.EOL_SOON_DAYS` 日以内）
    UPDATE_AVAILABLE = "update_available"  # 推奨の系列が、使っている系列より新しい
    UNKNOWN = "unknown"  # リリース情報に無い系列（取得前・未対応）
    LATEST = "latest"  # 最新の系列を使っている
    REFERENCE = "reference"  # 下限の指定で、実際に動いている版が分からない。参考表示のみ

    @property
    def rank(self) -> int:
        """対応が急ぐ順の位置（0 が最も急ぐ）。"""
        return list(RuntimeState).index(self)


class RuntimeAlertKind(StrEnum):
    """通知の種類。定義順が、通知に載せる順（対応が急ぐものを先に）。"""

    EOL = "eol"  # 使っている系列のサポートが終了した
    EOL_SOON = "eol_soon"  # 使っている系列のサポート終了が近い
    NEW_RELEASE = "new_release"  # 新しい系列が公開された
