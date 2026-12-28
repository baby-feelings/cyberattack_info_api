"""取得した tarball（リポジトリ全体）の安全な展開と、一時ディレクトリの管理。"""
import io
import logging
import os
import tarfile
import tempfile
from types import TracebackType

logger = logging.getLogger(__name__)


def _data_filter_skipping_unsafe_links(
    member: tarfile.TarInfo, dest_path: str,
) -> tarfile.TarInfo | None:
    """`data` フィルターを適用し、危険なリンクは、そのメンバーだけを展開しない。

    コミットされた仮想環境の絶対パスへのリンクのような1件で、リポジトリ全体を検査できなく
    ならないようにする。展開先の外へ書き出すファイル名などは、これまでどおり例外にする。
    """
    try:
        return tarfile.data_filter(member, dest_path)
    except (tarfile.AbsoluteLinkError, tarfile.LinkOutsideDestinationError):
        logger.info("skipping unsafe link in tarball: %s", member.name)
        return None


def extract_tarball(tarball_bytes: bytes, dest_dir: str) -> str:
    """tarball を安全に展開し、リポジトリソースのルートディレクトリパスを返す。

    GitHub の tarball エンドポイントは常に単一のトップレベルディレクトリ
    （例: `owner-repo-<sha>/`）を含むため、それを見つけてルートとして返す。
    パストラバーサル対策として `data` フィルター（PEP 706）で安全に展開する
    （危険なリンクは飛ばす）。
    本プロジェクトは
    Python 3.13 のみ（`filter` 引数が使える版）のため、フィルターなしで展開するフォールバックは
    持たない（古い版で動いてしまうより、動かずに気づける方が安全。Fail Fast）。
    """
    with tarfile.open(fileobj=io.BytesIO(tarball_bytes), mode="r:gz") as tar:
        # filter は data フィルターを包んだもの（危険なリンクを飛ばすだけで、検査は緩めない）
        tar.extractall(dest_dir, filter=_data_filter_skipping_unsafe_links)  # noqa: S202

    entries = [
        e for e in os.listdir(dest_dir) if os.path.isdir(os.path.join(dest_dir, e))
    ]
    return os.path.join(dest_dir, entries[0]) if entries else dest_dir


class RepoArchive:
    """tarball を一時ディレクトリへ展開し、リポジトリのルートパスを渡す（`with` で使う）。

    一時ディレクトリは `with` を抜けるとき（例外時を含む）に必ず削除される。
    """

    def __init__(self, tarball_bytes: bytes) -> None:
        self._tarball_bytes = tarball_bytes
        self._tmp: tempfile.TemporaryDirectory[str] | None = None

    def __enter__(self) -> str:
        self._tmp = tempfile.TemporaryDirectory()
        try:
            return extract_tarball(self._tarball_bytes, self._tmp.name)
        except BaseException:
            self._tmp.cleanup()
            raise

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._tmp is not None:
            self._tmp.cleanup()
