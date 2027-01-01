"""Caddy のアクセスログ（ローテーション分を含む）の読み取り。"""
import gzip
from collections.abc import Iterable, Iterator
from datetime import datetime
from pathlib import Path
from typing import IO

from app.posture.access_probe.classify import LogHit, parse_line

_COMPRESSED_SUFFIX = ".gz"


class AccessLogMissingError(FileNotFoundError):
    """アクセスログが1つも無い。「0 件」と区別するために使う。"""


def _all_log_files(path: Path) -> list[Path]:
    """現在のログと、ローテーション済みのログ（`access-<日時>.log`・`.log.gz`）。無ければ空。"""
    if not path.parent.is_dir():
        return []
    return sorted(p for p in path.parent.glob(f"{path.stem}*{path.suffix}*") if p.is_file())


def _readable_log_files(path: Path) -> list[Path]:
    """読むログ。`.log` と `.log.gz` が両方ある間は、圧縮前だけを読む（二重に数えない）。"""
    files = _all_log_files(path)
    names = {f.name for f in files}
    return [f for f in files if not (f.suffix == _COMPRESSED_SUFFIX and f.stem in names)]


def _open_text(file: Path) -> IO[str]:
    """圧縮の有無に関わらず、テキストとして開く。"""
    if file.suffix == _COMPRESSED_SUFFIX:
        return gzip.open(file, "rt", encoding="utf-8", errors="replace")
    return file.open(encoding="utf-8", errors="replace")


def _parse_files(files: Iterable[Path]) -> Iterator[LogHit]:
    """読み取れた行を順に返す。壊れた行は飛ばす。"""
    for file in files:
        with _open_text(file) as handle:
            for line in handle:
                hit = parse_line(line)
                if hit is not None:
                    yield hit


def read_hits(path: Path) -> Iterator[LogHit]:
    """圧縮済みを含む、すべてのログを読む（日別の集計用）。ログが無ければ空。"""
    return _parse_files(_readable_log_files(path))


def read_hits_since(path: Path, since: datetime) -> Iterator[LogHit]:
    """`since` 以降のアクセスを、圧縮済みのログも含めて読む（直近の件数用）。

    圧縮済みを読まないと、ログが切り替わった直後に、件数が急に減って見える。
    ログが1つも無ければ `AccessLogMissingError`（0 件と誤解させない）。
    """
    files = _readable_log_files(path)
    if not files:
        raise AccessLogMissingError(f"アクセスログがありません: {path}")
    recent = [f for f in files if f.stat().st_mtime >= since.timestamp()]
    return (hit for hit in _parse_files(recent) if hit.ts >= since)
